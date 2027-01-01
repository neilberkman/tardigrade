# Writing Profiles

This guide walks through creating a tardigrade profile for your bootloader, from minimal to advanced. By the end you'll know how to describe your memory layout, define success, configure fault injection, and add semantic checks that catch state-correctness bugs.

For recovery searches carried across firmware builds, see [Recovery chain corpus](chain-corpus.md).

Profile settings apply to standalone audits, every profile in a persistent
session, worker batches and debug runs. Launching the bundled Robot suite
directly also applies supplied variables for metadata deltas, confirmation
cycles, function-return probes, residual images and reset-vector bounds.

Metadata-delta checks require `fault_sweep.mode: runtime` and execute
evaluation with ordinary single-cut faults. Profiles refuse them with instruction skips, read bit flips, timed
resets, timed bit corruption, NVS corruption, phase-two faults (including
recovery-state searches), hook faults, confirmation cycles, metadata faults,
multi-fault sequences or marginal operations: these runs do not collect the
required before-and-after field snapshots. Confirmation cycles require execute
evaluation and a fast or MRAM backend; the slow `nvm_ctrl` backend is refused.
Evaluation-mode overrides are subject to these restrictions too.
Direct Robot launches refuse these combinations before running a fault point.

## Pinning image and ELF contents

Use `input_sha256` to check that an audit uses the files you expect. A binary
image and the ELF that supplies its symbols can change independently. This
example pins both `firmware.bin` and `firmware.elf` because the staging check
looks up `vector_table` in the ELF.

```yaml
images:
  staging: examples/vulnerable_ota/firmware.bin
success_criteria:
  image_hash: true
  allowed_images: [staging]
  memory_checks:
    - {image: staging, symbol: vector_table, op: nonzero}
input_sha256:
  images.staging: "bc35bdcf2b4974acbe030df9d67b94eb86f139a3104e9d0085d6d6b286819fa3"
  image_symbols_elf.staging: "1d1e26405bdc3a8abb636781fef35cb51f8578bad910de33e33de247fb940a87"
```

Compute each digest with `sha256sum FILE` or `shasum -a 256 FILE`. Use exactly
64 hexadecimal characters, in either case. A malformed value is a profile
error naming the entry in `input_sha256`.

Choose a key for each file you want to pin.

- `images.<slot>` pins the image, including its symbols if the image is an ELF.
- `bootloader.elf`, `symbols_elf` and `firmware_elf` pin the corresponding
  declared files. Without `allowed_images`, a symbol check uses `symbols_elf`
  if set and `bootloader.elf` otherwise.
- `image_symbols_elf.<slot>` pins the file at the image path with its suffix
  replaced by `.elf`. At least one memory or config check must resolve a
  symbol in that file. With `allowed_images`, a check that names an `image`
  looks up the symbol only for that image. A check without `image` looks it up
  for each allowed image. An unused sibling key is a profile error.
- `offset_image.<slot>` pins the base image that MCUboot trigger discovery can
  try for the update slot, for example `update.bin` beside `update_offsetslot.bin`.
  It requires `update_trigger: auto`, execute mode, a nonempty fault range
  and another erase boundary inside the slot. A pre-boot state, update
  sequence or multi-component run excludes discovery.

For a phase or component, prefix `images.<slot>` or `image_symbols_elf.<slot>`
with `update_sequence[<index>].` or `multi_component.components[<index>].`.
Indices start at zero. Use the key of the phase that declared the image,
even when a later phase boots it from another slot. For example, use
`update_sequence[0].image_symbols_elf.staging: "<digest>"` in `input_sha256`
for the first phase's staging ELF. A component also accepts
`multi_component.components[<index>].bootloader.elf`.

Slot names can contain dots, so `images.staging.symbols_elf` names a slot
called `staging.symbols_elf`. Unknown keys, generated content and setup
scripts cannot carry a pin.

The digest covers the original file, before image padding, pre-boot writes,
setup hooks, hash-bypass patches or runtime staging. It is separate from the
slot-content hashes used by `success_criteria.image_hash`. If a child profile
replaces an inherited file, it inherits the pin from `base_profile` too.
Update the digest if the contents differ. If a child replaces a phase or
component list, each inherited key must identify an input in the child.

Before calibration, `audit`, `audit --check-only` and `check` compare every
pinned file with its expected digest. On a mismatch, the command exits with
status 2 and reports the key, original path, expected digest and actual digest.

A `--robot-var` replacement of a pinned input is refused before calibration,
naming the variable and its `input_sha256` key. This covers the corresponding
`BOOTLOADER_ELF`, `SYMBOLS_ELF`, `FIRMWARE_ELF`, `IMAGE_<slot>` and
`IMAGE_<slot>_PATH` variables, and `UPDATE_SEQUENCE_FILE` for phase inputs.
A `--robot-var` replacement of an entry with no expected digest is accepted.
Only files with stated expectations are read for this check.

Commands check the pin on any file they use to resolve a symbol or read an
image header. This includes rejudging a report, rendering source locations
and debugging a fault point. The audit also compares pins with recorded
file loads. See
[Digests of loaded firmware files](report-formats.md#digests-of-loaded-firmware-files)
for how to interpret mismatches and missing records.

## Starting point

Every profile is a YAML file with `schema_version: 1`. The simplest useful profile needs five things: a platform, a bootloader ELF, memory layout, at least one slot image, and success criteria.

## Target source provenance

When the target artifact was built from a separate source checkout, declare
its source revision explicitly. This metadata is copied into the report
as `target_source`, including containerized Renode runs. Tardigrade records
only what the profile declares; it never guesses a target revision from an ELF
filename, runtime path, or the audit-tool checkout.

```yaml
target_source:
  name: example-bootloader
  repository: https://example.invalid/example/bootloader
  revision: 4f8c0d3e2a1b9876543210fedcba0123456789ab
```

`revision` is a bounded, whitespace-free source identifier supplied by the
profile. For exact Git provenance, use the complete 40-character (SHA-1) or
64-character (SHA-256) object ID. The mapping also accepts `commit` as a
Git-specific spelling for a complete hexadecimal object ID; it is normalized
to `revision` in the report. `revision` and `commit` cannot both be supplied.
`name` and `repository` are optional descriptive fields and are retained after
trimming and basic validation.

```yaml
schema_version: 1
name: my_bootloader_upgrade
description: "Power-loss resilience during firmware upgrade"

platform: platforms/cortex_m4_flash_fast.repl
flash_backend: faultFlash

bootloader:
  elf: path/to/bootloader.elf
  entry: 0x00000000

memory:
  sram: { start: 0x20000000, end: 0x20040000 }
  write_granularity: 4
  page_size: 0x1000
  slots:
    exec: { base: 0x0000C000, size: 0x76000 }
    staging: { base: 0x00082000, size: 0x76000 }

images:
  exec: path/to/current_firmware.bin
  staging: path/to/new_firmware.bin

success_criteria:
  vtor_in_slot: exec

fault_sweep:
  mode: runtime
  evaluation_mode: execute
  max_writes: auto

expect:
  should_find_issues: false
```

Run it:

```bash
python3 scripts/audit_bootloader.py --profile my_profile.yaml --output /tmp/my_audit.json --quick
```

By default, `--quick` selects up to three representative points independently
for each enabled fault family or selector, so mixed campaigns can run more
than three points. If it passes, drop `--quick` for the full configured sweep.

For single-cut power-loss campaigns with a width-explicit calibration trace,
the smoke points represent distinct faulted states. See
[quick selection](#running-sweeps) for the selection rule.

### Separate symbol and debug ELF

`bootloader.elf` is always the only ELF loaded into the emulated machine. When
the persistent application is linked separately from a first-stage loader, set
top-level `symbols_elf` to the application ELF:

```yaml
bootloader:
  elf: loader.elf
  entry: 0x08000000
symbols_elf: app.elf
```

Tardigrade then uses `app.elf` for chain-key and corpus-replay naming,
write-site naming, recovery-coverage symbols, DWARF and code bytes, failure
explanations, flash-wear issuer attribution, and runtime symbol lookups.
Runtime lookup checks `symbols_elf` first and then `bootloader.elf`; a glob
returns matches from the first ELF containing a match. Function addresses have
the Thumb bit cleared. Data addresses retain their byte offset. Confirm-cycle
function lookup checks `firmware_elf` first when it is declared, then uses the
ordinary symbol sources. Recovery resets reload only `bootloader.elf`, so
interrupted slot contents are not overwritten.

Symbol features require a readable ELF with a symbol table and the host
Python dependency `pyelftools`, installed by `requirements.txt`. The host
supplies the symbol data to the emulator. Neither `nm`, an Arm toolchain nor a Python interpreter
is required where Renode runs, including in the runner container. Exported
reproducers carry their symbol data with them. Exact and glob lookups use
these tables; additional symbols registered only with Renode are not
searched.

A declared `symbols_elf` must be readable and contain a symbol table. The
profile is refused at load if either requirement fails, even without a
configured symbol. A bootloader ELF without a symbol table is accepted when
no symbol lookup is requested; diagnostic context then omits the function
name. Loading the bootloader itself has the ordinary ELF requirements.

A requested lookup against an unreadable ELF or an ELF without a symbol
table is refused. Configured names are checked when the profile is loaded;
names chosen by setup scripts are checked at lookup. Direct Robot launches
check symbol sources at first use. Errors name the file and requested symbol.
`resolve_symbol` refuses missing or ambiguous matches. `resolve_symbols`
returns an empty list when an exact name or glob has no matches.

Every `sweep_hash_bypass_symbols` name must resolve. Each name uses the first
source with a match: `symbols_elf`, then `bootloader.elf`. Every matching
address in that source is patched, including multiple definitions of one
name. An absent name refuses the profile and lists the files searched. Audits,
debugger runs and exported reproducers use this order.

`--robot-var` ELF path overrides supply the symbol data for that run.
Relative ELF overrides use the audit working directory. ELF variable names
follow Robot rules: case, underscores and spaces are ignored.
ELF contents and the symbol reader participate in calibration caching. Reports
record the digest of the ELF bytes used to prepare symbol data. An audit
prepares one table file and shares it across its launches; temporary audit
files are removed when the audit ends. `--keep-run-artifacts` retains them.

### Precise write-trace activation

Backends that expose `TrackingStartAddress` can defer campaign tracking until a
known instruction address, avoiding instrumentation of unrelated boot-time
writes.
Set `fault_sweep.tracking_start_address` to a 32-bit instruction address, or
set `tracking_start_symbol` to resolve a function from `symbols_elf` (falling
back to `bootloader.elf`). The forms are mutually exclusive. The default `0`
preserves tracing from reset. If a nonzero address is configured
for a backend without this capability, the runtime fails clearly.

```yaml
fault_sweep:
  tracking_start_symbol: operation_begin
```

Before activation, reads and writes retain normal persistent-memory behavior,
but write counts, traces, and armed write faults remain dormant. Reaching the
boundary clears the property to zero atomically, and the next program is
campaign write 1. A peripheral reset preserves storage and restores a
configured nonzero boundary to its waiting state; profiles that omit the
boundary retain the prior always-active behavior.

For recovery-state searches and explicit phase-two pairs or chains, set
`fault_sweep.recovery_tracking_start_address` to `reset` (or `0`) to count
from the first instruction after a cut, or to an instruction address to wait
for a different recovery boundary. `recovery_tracking_start_symbol` is the
mutually exclusive symbolic form.

```yaml
fault_sweep:
  tracking_start_address: 0x100000B6
  recovery_tracking_start_address: reset
```

The first address applies to calibration and cut one. The recovery setting
applies on the boot where cut two is armed and on each later chain boot.
It also applies to the boot used to evaluate the final state. Omitting the
setting lets a search and its live cross-checks inherit the first-cut
address. Standalone explicit recovery cuts then count from reset.

Both the computed recovery boot and live chain restore the persistent bytes
and uncorrectable marks into a recovery shell. The host supplies the original
request through first-boot setup. Put a one-shot request in a declared
volatile region so the shell clears it on recovery. If a harness replays an
input on recovery, deliver the same payload on the same logical boot at the
same emulated time or instruction boundary in both runs. Boot one is the
original update. After one cut the computed source boot is boot two, the
same boot that arms cut two in the live chain. Use timing relative to that
boot, independently of search traversal order or host wall time.

### Boot role and recovery boot invocation sequence

Tardigrade exposes the active boot's role (`boot_role`) to `setup_script`,
`boot_cycle_hook`, and `state_probe` (`collect_state`, `probe`, and
`describe_ranges`) on every boot:

| Field | Python global / `context` key | Renode monitor variable | Values |
| --- | --- | --- | --- |
| `boot_role["phase"]` | `boot_phase`, `context["boot_phase"]` | `$boot_phase` | `"first_operation"` or `"recovery"` |
| `boot_role["generation"]` | `boot_generation`, `context["boot_generation"]` | `$boot_generation` | `0` on `first_operation`; `1`, `2`, … on recovery after cut `1`, `2`, … |
| `boot_role["source"]` | `boot_source`, `context["boot_source"]` | `$boot_source` | `"computed_source"` (`state_search`, trace replay) or `"live_injection"` (live execute, `phase2_fault`, `phase2_fault_chain`, `multi_fault`, `tardigrade debug`) |
| `boot_role["is_computed_source"]` | `is_computed_source`, `context["is_computed_source"]` | `$boot_is_computed_source` (`"true"` / `"false"`) | `True` for `"computed_source"`, `False` for `"live_injection"` |
| `boot_role["is_live_injection"]` | `is_live_injection`, `context["is_live_injection"]` | `$boot_is_live_injection` (`"true"` / `"false"`) | `True` for `"live_injection"`, `False` for `"computed_source"` |
| `boot_role["preceding_cut"]` | `preceding_cut`, `cut`, `context["preceding_cut"]` | `$boot_preceding_cut_json`, `$boot_cut_operation`, `$boot_cut_index`, `$boot_cut_address`, `$boot_cut_fault_type` | `None` on `first_operation`; normalized dict `{cut, cut_index, operation, operation_index, fault_at, fault_type, fault_code, address}` (plus optional `pc`, `call_context`, `torn_word`, `mram_torn_word`, `text` when available; `point_id` is added later during host report annotation) on `recovery`. For base codes in the code table (such as `w`, `w:sp`, `e`, and `a`), `fault_type` carries the resolved cut type name in both live and computed-source recovery boots; a parameterized selector such as `security_state_erase` (`w:ss:...`) is not resolved to its selector name (live recovery resolves the base code `power_loss`, while computed-source replay carries the raw wire string) |
| `boot_role["preceding_cuts"]` | `preceding_cuts`, `context["preceding_cuts"]` | `$boot_preceding_cuts_json` | `[]` on `first_operation`; ordered list of normalized cut dicts leading to this recovery boot |
| `boot_role["reset_kind"]` | `boot_reset_kind`, `reset_kind`, `context["reset_kind"]` | `$boot_reset_kind` | `"power_on"`, `"power_loss"`, or `"warm"` |
| `boot_role["cycle"]` | `boot_cycle`, `context["cycle"]` | `$boot_cycle` | `0` on the initial boot of a generation; `1..boot_cycles-1` on follow-up cycles |

If a cut supplies only a fault name, `fault_code` records the corresponding
wire code. For example, `otp_stuck_bit` gives `os` and `i2c_nack` gives `in`.
An unknown name raises an error. If `fault_type` contains a wire code,
`fault_code` preserves its parameters. For success-criteria overrides,
both `pc` and `p2` belong to the `phase2_fault` family.

In `setup_script` (`.resc`), both Renode monitor variables (`$boot_phase`,
`$boot_generation`, `$boot_source`, `$boot_reset_kind`, `$boot_cut_index`,
etc.) and IronPython globals (`boot_role`, `get_boot_role()`, `boot_phase`,
`boot_generation`, `boot_source`, `is_computed_source`, `is_live_injection`,
`preceding_cut`, `preceding_cuts`, `boot_reset_kind`, `boot_cycle`) are updated
before `include @<setup_script>` runs. This lets a single `setup_script`
branch on `boot_phase == "first_operation"` vs `boot_phase == "recovery"` (or
`boot_generation`) to seed an initial request on boot one and deliver a host
recovery message on recovery boots.

Profiles can also supply JSON-compatible arguments to a shared setup script:

```yaml
setup_args:
  request: prepare
  block_count: 12
update_sequence:
  - name: prepare
    fault_injection: false
    setup_script: targets/store/setup.resc
    setup_args:
      request: seed
    success_criteria:
      vtor_in_slot: exec
      expected_image: exec
  - name: install
    fault_injection: true
    setup_script: targets/store/setup.resc
    setup_args:
      request: install
```

The global `setup_args` is available to the setup script and Python boot-cycle
hooks. Phase entries inherit the profile mapping and override keys they set.
The resolved profile section of the audit report records both the profile
mapping and each phase's merged mapping.

Standalone reproducer export follows local Python imports from the active
setup script and boot-cycle hook. Declare helpers that are loaded dynamically
or after a custom `sys.path` change with the optional top-level list:

```yaml
bundle_support_files:
  - targets/store/support
  - targets/store/generated_codec.py
```

Each entry must be an existing file or directory and follows the same profile
path resolution rules. Directories are copied recursively under `hooks/`.
Strict profile validation rejects non-string entries, and export rejects
missing paths or staged-path collisions.

Wherever the engine controls execution, a computed-source recovery boot
(`state_search` and trace replay) and a live recovery boot (`run_execute_fault`,
`run_phase2_fault`, and `run_phase2_fault_chain`) execute the identical
sequence of reset, state restoration, script, and hook invocations:

1. **Bind `boot_role`**: Set `phase="recovery"`, `generation=k`,
   `source="computed_source"` (or `"live_injection"`), `preceding_cut`,
   `preceding_cuts`, `reset_kind="power_loss"` (or `"warm"` for non-power
   faults), and `cycle=0`.
2. **Reset machine and re-enable CPU time handles**: Run `_machine_reset()`
   (`powerDomain.PowerLost` → `machine Reset` → `powerDomain.PowerRestored`
   when `PowerResetDomain` is active) and pause (`machine Pause`). Both
   `PowerResetDomain` (`PowerRestored`, `Reset`, `WarmReset`) and the Python
   reset handler re-enable `cpu.TimeHandle.Enabled = true` on every unhalted
   CPU so that every released CPU runs from the exact reset instant without a
   1-quantum lag, even when the preceding run halted the CPU mid-quantum from a
   memory hook, watchpoint, interrupt-begin hook, or peripheral fault.
3. **Clear volatile state**: Zero `memory.sram` and resolved
   `memory.volatile_regions` (preserving `memory.retained_regions`), verify
   that any volatile `success_criteria.marker_address` was cleared, reload the
   bootloader ELF segments, and restore platform hardware-init registers.
4. **Restore persistent snapshot and uncorrectable marks**: Write the faulted
   or computed persistent NVM bytes (`saved_flash`), restore any separate OTP
   snapshot, and restore MRAM uncorrectable-word marks (`uncorrectable_offsets`).
5. **Run `setup_script`**: Export `boot_role` to Python globals and Renode
   monitor variables and execute `include @<setup_script>` (or the active
   `update_sequence` phase's `setup_script`). Declarative `pre_boot_state` /
   `update_trigger` writes run only on `first_operation` (`generation == 0`),
   never on `recovery`, so they never clobber the cut's persistent state.
6. **Prime CPU entry**: Run `prime_bootloader_entry()` to load `SP` and `PC`
   from the vector table at `bootloader.entry` in the restored image, set
   `cpu.IsHalted = False`, and re-verify `cpu.TimeHandle.Enabled = True` on all
   released CPUs.
7. **Probe `fault_snapshot` state**: Invoke `state_probe` (`collect_state` or
   `probe`) with `context["stage"] == "fault_snapshot"` and
   `context["boot_role"]`.
8. **Prepare counters and run cycle 0**: Reset peripheral counters for recovery
   (`reset_nvmc_for_recovery`), re-affirm MRAM uncorrectable-word marks, clear
   the uncorrectable-read log, and run CPU emulation (`run_until_done`).
9. **Evaluate cycle 0 and probe `boot_cycle` (`cycle=0`)**: Evaluate
   `evaluate_boot_outcome`; when `boot_cycles > 1`, invoke `state_probe` with
   `context["stage"] == "boot_cycle"`, `context["cycle"] == 0`, and
   `context["boot_role"]`.
10. **Run follow-up boot cycles (`1..boot_cycles-1`)**: For each follow-up
    cycle `c`, update `boot_role` to `cycle=c` and `reset_kind="warm"`, invoke
    `boot_cycle_hook` (passing `boot_role` via `context` and globals), snapshot
    current persistent NVM and uncorrectable marks, repeat steps 2–6 with
    `reset_kind="warm"` (including `setup_script` and
    `prime_bootloader_entry()`), run CPU emulation for cycle `c`, and invoke
    `state_probe` with `context["stage"] == "boot_cycle"`,
    `context["cycle"] == c`, and `context["boot_role"]`.
11. **Probe `post_boot` state and explain failures**: Restore `boot_role` to
    `cycle=0` and invoke `state_probe` with `context["stage"] == "post_boot"`
    and `context["boot_role"]`. During post-run failure explanation,
    `state_probe.describe_ranges(context)` also receives `context["boot_role"]`.

## Profile inheritance

A profile can extend a base profile with `base_profile`. The child profile deep-merges on top of the base: dicts merge recursively, lists and scalars in the child replace the base value. The base path is resolved relative to the child profile's directory.

<!-- docs-test: base_dir=profiles -->
```yaml
# profiles/mcuboot_pr2100_broken.yaml
base_profile: mcuboot_head_upgrade.yaml
name: mcuboot_pr2100_broken
bootloader:
  elf: path/to/broken_commit.elf
expect:
  should_find_issues: true
```

This inherits everything from `mcuboot_head_upgrade.yaml` (platform, memory layout, images, fault_sweep, etc.) and overrides only the fields specified. Chains are supported -- a base can itself declare a `base_profile`. Cycles are detected and rejected. Maximum chain depth is 10.

`load_profile` and `ProfileConfig` resolve relative input paths such as slot
images, setup scripts, `state_probe.script`, `invariant_providers`,
`fuzz_corpus`, `boot_cycle_hook`, and `bundle_support_files` against the
repository root first, then the current working directory, and finally the
profile directory. If a configured `boot_cycle_hook` file does not exist at
any of those locations, `load_profile` raises `ProfileError` and lists every
candidate path it checked.

## Choosing a platform

Tardigrade ships several platform backends. Pick the one that matches your MCU and NVM technology:

| Platform file                               | Execute mode    | `flash_backend` | Backend class                              | NVM type                               | Write granularity |
| ------------------------------------------- | --------------- | --------------- | ------------------------------------------ | -------------------------------------- | ----------------- |
| `platforms/cortex_m4_flash_fast.repl`       | Yes             | `faultFlash`    | `NRF52NVMC`                                | NOR flash                              | 4 bytes           |
| `platforms/cortex_m4_flash.repl`            | Yes             | `faultFlash`    | `NRF52NVMC` (plus `nvm_ctrl` for slot NVM) | NOR flash (NVMemory for slot data)     | 4 bytes           |
| `platforms/cortex_m0_hybrid_nvm.repl`       | Yes             | `nvm_ctrl`      | `NVMemoryController`                       | Mapped boot ROM + NVMemory data        | 4 bytes           |
| `platforms/cortex_m0_mram_tracked.repl`     | Yes             | `mramTracker`   | `MappedMRAMTracker`                        | Executable MappedMemory + MRAM tracker | 8 bytes           |
| `platforms/cortex_m0_copy_tracked.repl`     | Yes             | `mramTracker`   | Direct persistent-store tracking           | Executable MappedMemory + MRAM tracker | 4 bytes           |
| `platforms/cortex_m0_mapped_faultctrl.repl` | Yes             | `faultFlash`    | `NRF52NVMC` (NVMC / instruction-skip only) | MappedMemory + NVMC fault controller   | 4 bytes           |
| `platforms/cortex_m0_otp_flash_fast.repl`       | Yes             | `faultFlash`    | `NRF52NVMC` with `OTPMemory`             | Executable mapped storage + OTP fuses  | 4 bytes           |
| `platforms/nrf52840_external_nvm.repl`      | Yes             | `spiNor`        | `SPINORFlash` (also `faultFlash`, `i2cEeprom`) | External JEDEC SPI NOR / I2C EEPROM | 4 bytes           |
| `platforms/stm32f103.repl`                  | Yes             | `faultFlash`    | `STM32F1FlashController`                   | STM32F103 NOR flash (1 KiB pages)      | 2 bytes           |
| `platforms/stm32f4.repl`                    | Yes             | `faultFlash`    | `STM32F4FlashController`                   | STM32F4 NOR flash                      | 4 bytes           |
| `platforms/stm32f4_fast.repl`               | Yes             | `faultFlash`    | `STM32F4FastFlash`                         | STM32F4 fast NOR flash                 | 4 bytes           |
| `platforms/stm32l476.repl`                  | Yes             | `faultFlash`    | `STM32L4FlashController`                   | STM32L476 dual-bank ECC NOR flash      | 8 bytes           |
| `platforms/stm32h743_tardigrade.repl`       | Yes             | `faultFlash`    | `STM32H7FlashController`                   | STM32H743 dual-bank NOR flash          | 4 bytes           |
| `platforms/stm32h743_fast.repl`             | Yes             | `faultFlash`    | `STM32H7FastFlash`                         | STM32H743 fast dual-bank NOR flash     | 4 bytes           |
| `platforms/stm32h753_tardigrade.repl`       | Yes             | `faultFlash`    | `STM32H7FlashController`                   | STM32H753 dual-bank NOR flash + crypto | 4 bytes           |
| `platforms/nucleo_h753zi_tardigrade.repl`   | Yes             | `faultFlash`    | `STM32H7FlashController`                   | NUCLEO-H753ZI dual-bank NOR flash      | 4 bytes           |
| `platforms/cortex_m0_nvm.repl`              | No (state only) | `nvm_ctrl`      | `NVMemoryController`                       | Generic NVMemory                       | 8 bytes           |
| `platforms/cortex_m0_nvm_flash.repl`        | No (state only) | `nvm_ctrl`      | `NVMemoryController`                       | NVMemory with flash controller         | 4 bytes           |
| `platforms/cortex_m0_nvm_generic_ctrl.repl` | No (state only) | `nvm_ctrl`      | `GenericNvmController`                     | NVMemory with command-register ctrl    | 8 bytes           |
| `platforms/cortex_m0_otp.repl`              | No (state only) | `nvm_ctrl`      | `NVMemoryController` + `otp` (`OTPMemory`) | NVMemory + OTP fuses                   | 4 bytes           |

Internal test fixtures without a Tardigrade fault-injection backend (`platforms/cortex_m0_hybrid.repl`, `platforms/cortex_m0_mapped.repl`, `platforms/nrf52840_nvmc_psel.repl`) are omitted from this table and are not intended for user profiles. Note also that `platforms/cortex_m0_mapped_faultctrl.repl` tracks NVMC register writes and `instruction_skip`, not direct memory-mapped CPU stores (use `platforms/cortex_m0_mram_tracked.repl` for direct-write bootloaders).

The STM32H7, STM32F4, STM32F1, and STM32L4 platforms use dedicated flash controller peripherals (`STM32H7FlashController.cs`, `STM32F4FlashController.cs`, `STM32F1FlashController.cs`, `STM32L4FlashController.cs`). `STM32F1FlashController` models STM32F1 half-word (`ProgramUnitSize = 2` bytes) programming and 1 KiB / 2 KiB page erases (`FLASH_CR.PER`/`MER`/`STRT`, `PGERR` on non-zero writes to non-erased half-words while permitting `0x0000`, and bus errors on non-half-word writes in `PG` mode or wrong key sequences). `STM32L4FlashController` models STM32L4 64-bit double-word (`ProgramUnitSize = 8` bytes) programming across two 32-bit word writes, 32-double-word fast row programming (`FSTPG`), dual-bank 2 KiB page and bank erases (`BKER`, `PNB`, `MER1`, `MER2`), `EOP` gated on `EOPIE = 1`, and 64-bit ECC (`FLASH_ECCR.ECCD` + Cortex-M NMI on double-bit errors, `FLASH_ECCR.ECCC` + Flash IRQ when `ECCIE = 1` on single-bit errors). Both STM32F1 and STM32L4 models make five intentional simplifications relative to silicon: `FLASH_SR.BSY` always reads `0` (programs and erases complete synchronously), `WRP`/`PCROP` write and readout protection are not enforced, option-byte register writes are not persisted across external cold snapshot reloads, dual-bank `BFB2` boot-bank swap remapping is not modeled, and on STM32L4 an uncorrectable ECC read pends NMI from the post-access memory hook so the NMI is taken after the faulting load instruction completes. The OTP platform enables OTP fuse-blow fault types.

`flash_backend` must name the sysbus peripheral that tardigrade instruments for fault injection. This is required.

On `platforms/stm32f4_fast.repl`, a firmware program retains its trace index,
address, four-byte merged value and width even when the stored bytes equal
their prior values. Replay cross-checks compare those operations with live
cuts.

The sweep chooses its MRAM or flash handling from the peripheral, not only from this name: a `MappedMRAMTracker` is an MRAM backend under any sysbus name (for example `tracker`), so `mram_torn_word`, the exact program trace, trace replay and the live cross-check apply to it exactly as they do to one named `mramTracker`.

## Memory layout

### Slots

`memory.slots` defines named regions. The two standard names are `exec` (active/primary) and `staging` (download/secondary). Some bootloaders use a third slot:

<!-- docs-test: platform=platforms/stm32f4_fast.repl -->
```yaml
memory:
  sram: { start: 0x20000000, end: 0x240A0000 }
  write_granularity: 8
  slots:
    exec: { base: 0x08040000, size: 0x80000 }
    staging: { base: 0x080C0000, size: 0x80000 }
    tertiary: { base: 0x08140000, size: 0x80000 }
```

`write_granularity` is the minimum write unit in bytes (4 for typical NOR flash, 8 for MRAM).

State evaluation supports write units of 4 or 8 bytes and refuses other
`write_granularity` values. Execute evaluation uses the storage model's
program operations.

`page_size` is the effective erase unit used by state evaluation and as a fallback geometry hint for semantic cutpoints like `swap_progress`. On uniform flash, this is usually the real sector size. On non-uniform flash, calibration erase traces are preferred because they provide the actual per-sector map; `page_size` is only a fallback.

The run uses the selected storage model's erase unit when it provides one,
including values configured in the platform description or `machine_properties`.
An explicit `memory.page_size` must equal that unit; loading a contradictory
profile fails with both byte counts in the diagnostic. For non-uniform flash,
declared or modeled erase regions determine the sector size at addresses they
cover; `page_size` supplies the fallback outside those regions. The fallback
on STM32F4 is the model's largest sector size. External EEPROM uses its modeled
page buffer size as the persistence unit rather than a flash erase sector.

MRAM has a program word and no modeled erase unit. Its run uses
`memory.page_size`, with a default of 4096 bytes when omitted. `WordSize`
continues to control the program word independently. An MRAM tracker with an
enabled erase command port uses that port's configured erase size and requires
agreement with an explicit `memory.page_size`. A live storage model that differs
from the resolved run page size stops the audit before calibration, naming
`memory.page_size` and both byte counts. The run page size sets automatic
write-back capacity. Address-specific erase fallbacks, trailer boundaries,
sector evidence, the staging offset-header probe and page-scoped corruption
use declared regions first, modeled regions second, and the run page size
where neither covers the address. Host tools retain the geometry resolved
when the profile is loaded, including its repository root. Explicit erase sizes
in traces take precedence. Headerless image hashing uses declared or modeled
erase geometry; an omitted MRAM page size does not declare a reserved trailer.

`erase_fill` is an optional single-byte value (`0x00`–`0xFF`) that overrides the default erased-memory byte used to pad short images for digest checks and writeback reconstruction. Set it when a backend erases to a non-default byte (for example, `memory.erase_fill: 0xFF` for an MRAM peripheral with `EraseFill: 0xFF`). At runtime, before images load, the sweep compares the padding byte in use against the live backend's `EraseFill` and stops with an error if they differ.

### Flash program and erase timing

Use `memory.flash_timing` on a runtime execute profile (either a zero-point control or a full fault sweep) to run with datasheet program and erase latencies on the Renode virtual clock. Omitting the setting or selecting `off` uses the default instantaneous operations.

```yaml
memory:
  flash_timing: typical
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  max_writes: auto
```

Use `typical` or `maximum` with the nRF52840 (`NRF52NVMC`), STM32F103 (`STM32F1FlashController`), STM32F429 (`STM32F4FlashController`, `STM32F4FastFlash`), STM32L476 (`STM32L4FlashController`), STM32H743/H753 (`STM32H7FlashController`, `STM32H7FastFlash`), or 28F128J3 CFI (`CFIFlash`) models. The nRF52840 datasheet gives a single value for each operation (`41 µs` word write, `85 ms` page erase, `169 ms` mass erase), which are used for both `typical` and `maximum`. On STM32F103, half-word programming (`53 / 70 µs`) and 1 KiB page or mass erases (`20 / 40 ms`) hold `FLASH_SR.BSY`. On STM32L476, double-word programming (`82 / 91 µs`), 32-double-word fast row programming (`1.91 / 2.12 ms`), 2 KiB page erases (`22.02 / 24.47 ms`), and bank/mass erases (`22.13 / 24.59 ms`) hold `FLASH_SR.BSY`. On STM32F429, external-VPP sector, bank, and mass erases support `typical` timing only. The STM32H7 models have separate bank timers and start one program timer for a full 32-byte flash word or an explicit force-write. [Part numbers, datasheet revisions and timing tables](flash-timing.md)

For an `NVMemory` backend, including its generic command controllers, supply measured microseconds for the platform. For example, `flash_timing: {program_us: 20, erase_us: 5000}` charges 20 µs per program unit and 5 ms per erase command. These example values describe a synthetic device. The mapped MRAM tracker, AN521 code SRAM and OTP peripheral have no part timing profile.

### Flash wear

Set `memory.flash_wear: {mode: count}` to measure the clean control of a
runtime execute audit. The default is `off`. `count` keeps the array and
status behavior of healthy storage. To run just the control, set
`fault_sweep.max_writes: 0` and `fault_sweep.fault_types: []`. Set the
update trigger explicitly for a control-only profile that needs one.

```yaml
memory:
  flash_wear:
    mode: fail
    endurance_cycles: 5
    seed: 23
    cycles: 4
update_trigger:
  type: mcuboot_trailer_magic
  slot: staging
  max_align: 8
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  max_writes: 0
  fault_types: []
```

- `mode: fail` enables the wear model. The first `endurance_cycles` erases
  succeed. The next erase wears the unit. Omit the override to use the
  [rated endurance of the controller's modeled part](flash-timing.md#flash-endurance).
  Configurable NOR storage needs an explicit override to enable failure.
- `seed` is an unsigned 32-bit integer and defaults to zero. It selects
  the deterministic stuck-bit pattern. `endurance_cycles` and `cycles` are
  positive unsigned 32-bit integers. `cycles` defaults to one.
- Repeat cycles use distinct raw MCUboot images and a staging trailer magic
  test-upgrade trigger. The runner boots the upgrade, resets without
  confirming it, and observes the revert. It restores only the initial
  staging bytes to present the next upgrade. This provisioning step is out
  of band and adds no device operations. Primary, scratch and wear state
  carry forward. Every requested cycle is emulated until the first wear
  failure, an unexpected boot, or the limit. The runner observes one more
  boot if the failure occurred during the upgrade.

Failure and repeat-cycle runs require zero fault points, warm resets, direct
durability, and a single boot per ordinary control. The profile loader refuses
custom setup and boot sequences for these runs. Repeat cycles also require a
mapped NOR backend and the generated staging trailer writes. A backend with no
erase/endurance model cannot run failure mode. These restrictions leave the
wear experiment independent of indexed fault sweeps and replay.

The `flash_wear` evidence includes observed sectors, erases per sector, issuing
PCs and ELF functions where resolved, hottest offsets, and projections based on
the first update. Unlisted sectors received zero erases. A sector with `n`
erases per update reaches endurance `E` in `ceil(E/n)` updates if the update
pattern stays the same. The projection excludes provisioning and the separate
revert boot. Campaign evidence includes cumulative counts, observed image bytes
and handoff, failure cycle and phase, and the number of emulated and skipped
cycles. See [report formats](report-formats.md) for the output fields.

### Word wear

`memory.word_wear` is an opt-in model of a program unit wearing out by its own
number of programs. It is off by default, and without it no model ever wears a
word.

<!-- docs-test: context=mram_platform -->
```yaml
memory:
  word_wear:
    correctable_after: 3
    uncorrectable_after: 5
```

Each word-granular memory model (`NVMemory`, also behind `NVMemoryController`
and `GenericNvmController`, `MappedMRAMTracker`, and
`CustomMemoryFaultTracker`) counts the completed, campaign-tracked programs of
every program unit. A unit programmed more than `correctable_after` times
reads as ECC-corrected: a CPU read returns the stored data and is counted. A
read that also touches a unit marked uncorrectable faults and is not counted,
whatever the counts of the units it covers.
A unit programmed more than `uncorrectable_after` times is marked
uncorrectable after that program and after every later one, so a CPU read of
it raises the same bus error as an interrupted `uncorrectable` program.
Tooling reads return the stored bytes. An erase of the unit, or an interrupted
program that rewrites it, clears the mark as for any marked unit; its count
stays, and its next completed program marks it again. An interrupted program
does not count. Programs before `tracking_start_address` are not counted, and
neither is a bulk image copy by tooling, such as the restore a cold recovery
makes, also when a delay on the model, or the clock of a separate controller
in timed write mode, completes the copy's programs after the copy has
returned. Counting stops at an interrupted operation and resumes with the
recovery boot: what the CPU goes on to program or read after a cut that
leaves it running is not part of the state recovery starts from.

Counts belong to one device life. They start at zero at the baseline of every
fault point (for an `update_sequence`, at the start of the faulted phase),
accumulate through the interrupted boot, and carry across the cut, the
recovery boot and every follow-up cycle; a machine reset does not clear them.
The memory model does the counting while firmware executes, so a profile with
`word_wear` runs every cut's prefix live instead of rebuilding it by trace
replay.

Each result row records `word_wear`: the two counts, `corrected_reads` (CPU
reads of corrected units in that device life), and `worn_units`, the address,
program count and state (`correctable` or `uncorrectable`) of every unit past
`correctable_after`. With `fault_sweep.report_uncorrectable_marks`, marks left
by wear are also listed with the other surviving marks in
`signals.uncorrectable_words_remaining` and `signals.uncorrectable_marks`.

Both counts are integers with `1 <= correctable_after <= uncorrectable_after`.
The option needs a runtime profile that executes the CPU and a memory model
with the counter; it is refused with `evaluation_mode: state` (also when the
command line selects it), `durability_model: writeback`, recovery-state
search, `sweep_strategy: distinct_states`, `memory.flash_wear` and any fault
type other than `power_loss` and `interrupted_erase` (a fault such as
`bit_corruption` lets its program complete, and the models count only
programs no fault is applied to). The fault types are checked on the
resolved profile, so a faulted `update_sequence` phase counts, and wear is
counted for one cut per point: `phase2_fault`, `metadata_fault`,
`marginal_operations`, `multi_fault`, `hook_fault`, `confirm_cycle`,
`partial_staging` and `state_fuzzer` are refused, the planner refuses a plan
that holds any mechanism other than a single `power_loss` or
`interrupted_erase` cut, and the runtime refuses such a fault list when it
arrives with wear on, at startup and on every batch of a persistent worker.
It is also refused with `memory.flash_timing` (a timed restore or image copy
by tooling returns before its programs complete, and they then overwrite the
state the next boot starts from, clearing marks as they go) and with the same
delay set on the device: `machine_properties`
that give a peripheral a non-zero `WriteLatencyMicros` or
`EraseLatencyMicros`, or an `OperationTiming` other than `off`, are refused
at load, and the runtime reads the memory model, the storage behind its
controller, the timing table of that controller and of a separate one named
by `nvm_controller`, and whether a controller has put its program clock on
the model, once the properties are applied, at the start of each device life,
after every setup script and boot-cycle hook, and before a cold restore, so a
delay from the platform description or one a script sets during a device life
is refused as well. It is refused in a multi-component profile, on the parent or on any component, because each component is calibrated,
planned and dispatched as a campaign of its own; with
`fault_sweep.cut_rotation` (wear runs every cut live, and a rotated run is
credited only for cuts rebuilt from the calibration trace); and with
`--robot-var`, which could set any of these behind the checks. `WORD_WEAR`
itself cannot be set with `--robot-var`, under any spelling Robot Framework
reads as that variable (it ignores case, spaces and underscores). The
computed first-cut state of a cut carries no program counts, so a profile
with the option reports no first-cut state identities, and the cached machine
shell (`ENABLE_MACHINE_SNAPSHOTS`) is not used, because restoring it would
bring back the counts of the moment it was saved.
The clean control runs under the same counts: when the uninterrupted update
programs a word past `uncorrectable_after` and then reads it, the control
reports that outcome and no cut is dispatched. `export-repro` refuses a row
recorded with `word_wear`, and any point of a profile that sets the option
whether or not a row is at hand, because a bundle starts from the stored
bytes and marks and has no program counts to continue from.

This is a campaign control for a plausible failure mode, not a datasheet
behaviour. No manufacturer document used here gives a per-word program count
after which a word turns correctable or uncorrectable, parts differ by
orders of magnitude in rated endurance, and real wear is statistical where
this model is a threshold. Choose small counts to reach the worn states
within a campaign, and read a finding as "the firmware does not survive a
word that wears out here", not as a prediction of when a part will.

Firmware issues a command, polls the part's status register, and sees the updated storage at expiry. Resetting an unarmed device during that interval discards its pending program, buffered data or erase while preserving previously completed units. When a power-loss, write, or erase fault is armed at operation $N$, operations $1 \dots N-1$ complete at their configured deadlines and the cut interrupts operation $N$ mid-flight, applying the configured torn-program or interrupted-erase outcome without letting the completion timer overwrite the faulted state.

### Postmortem flash evidence

For no-boot diagnostics, declare non-uniform erase geometry and optional
non-image regions under `memory`. Each `erase_regions` entry describes a
contiguous range divided into sectors of `sector_size`; each
`postmortem_partitions` entry is a named region such as scratch or metadata:

<!-- docs-test: platform=platforms/stm32f4_fast.repl context=stm32_slots -->
```yaml
memory:
  erase_regions:
    - { base: 0x08000000, size: 0x10000, sector_size: 0x4000 }
    - { base: 0x08010000, size: 0x10000, sector_size: 0x10000 }
    - { base: 0x08020000, size: 0x60000, sector_size: 0x20000 }
  postmortem_partitions:
    - { name: scratch, base: 0x08010000, size: 0x10000 }
```

Postmortem capture keeps the image header separate from vector-table
validation. `success_criteria.vector_table_offset` selects where the stack
pointer and reset vector are read, while the raw header remains available as
evidence. Trailer and raw partition evidence is bounded independently of
erase-sector size; larger regions retain their size, non-erased preview, and
SHA-256 without expanding the report. If geometry is not declared and the
active modeled backend has no known map, the report labels its uniform
`page_size` sector map as an approximation.

### How to find your slot addresses

From your linker script or partition table. For MCUboot, the DTS overlay defines `boot_partition`, `slot0_partition`, and `slot1_partition`. For custom bootloaders, grep your linker script for `ORIGIN` and `LENGTH` of each firmware region.

## Images

`images` maps slot names to binary files. These are raw firmware binaries (not ELFs) loaded into the corresponding slots before the sweep starts.

```yaml
images:
  exec: path/to/current.bin
  staging: path/to/update.bin
```

Omit a slot from `images` to leave it at the backend's erase fill. An explicit
bootloader segment, setup script, or pre-boot write can still supply bytes there.
Each image needs a slot in `memory.slots` and a non-empty file path. The audit
report lists the file loads observed during the sweep in `image_loads`, with the
slot, path, raw file SHA-256 and, for binaries, the load address.

For upgrade scenarios, `exec` has the old image and `staging` has the new one. For revert scenarios, swap them (the "new" image is in exec, "old" is in staging, and the bootloader should swap back).

If your bootloader reads image headers from the binary, include them. If it reads metadata from a separate trailer region, use `pre_boot_state` or `update_trigger` instead.

## Different-sized images

Some bootloader bugs only manifest when the two slot images have different sizes. For example, MCUboot PR [#2109](https://github.com/mcu-tools/mcuboot/pull/2109) corrupts headers after an interrupted swap-scratch resume because `boot_read_image_headers` reloads from the wrong slot -- but same-sized images hide the bug since both headers describe identical lengths.

To test with asymmetric images, use different binaries in the `images:` section:

```yaml
images:
  exec: path/to/app_19kb.bin # smaller image in exec
  staging: path/to/app_36kb.bin # larger image in staging
```

No special profile flag is needed -- the size difference comes from the image files themselves. The build script `scripts/build_mcuboot_head_matrix.sh` produces size-asymmetric pairs by padding or truncating the slot1 payload to a requested size (for example, 36 KiB versus the unmodified app payload), ensuring every MCUboot HEAD matrix config exercises geometry-dependent code paths.

If your bootloader validates image hashes (MCUboot does), the hash in the image header must match the actual payload. You cannot simply pad an arbitrary binary -- the image must be properly signed/hashed at the new size.

## Residual image testing (direct-XIP)

Direct-XIP bootloaders execute firmware in-place from flash or MRAM. When a new (smaller) image replaces an old (larger) one, stale bytes from the previous image may remain in the slot tail. On MRAM (no erase cycle) this is guaranteed. On flash, it depends on whether the OTA process erases the full slot before writing.

The bootloader typically only hashes `image_size` bytes. The slot tail is executable but unauthenticated -- a crafted small image could branch to known stale code in the tail.

The `residual_image` section simulates this scenario by loading a prior (larger) image first, then overwriting with the actual (smaller) image. Tail bytes from the prior image remain:

```yaml
residual_image:
  slot: staging # which slot to contaminate
  prior_image: path/to/old_large.bin # the prior (larger) image
  fill_pattern: 0x00 # optional: fill the tail between the two image sizes
```

`slot` must name a slot defined in `memory.slots`. `prior_image` is the path to the larger binary that was previously in the slot. With a prior image, `fill_pattern` fills the tail between the actual image's end and the prior image's end after loading both images. Without a prior image, it fills the entire slot before the actual image is loaded.

### Detecting stale tail execution

Use `max_reset_vector_offset` in `success_criteria` to flag if the reset vector points beyond the authenticated image boundary:

```yaml
success_criteria:
  vtor_in_slot: exec
  max_reset_vector_offset: 0x1000 # image_size of the new (small) image
```

After boot, tardigrade reads the reset vector (word at VTOR+4) and computes its offset from the slot base. If the offset exceeds `max_reset_vector_offset`, the boot is flagged as `wrong_image` -- the CPU would execute unauthenticated stale code.

State evaluation applies the same bound to the vectors in the copied exec
slot, without running the CPU. The runtime receives the prior-image path,
optional tail fill and reset-vector bound for every audit. The
`fault_residual_image_naive.yaml` fixture directs the staging reset vector to
offset `0x400` in the retained prior-image tail; its expected `wrong_image`
control demonstrates the boundary violation. A counterpart that tests slot
erasure requires firmware that actually erases the destination before copying.

### Example: naive vs erased

A naive bootloader that does not erase the slot before writing:

```yaml
residual_image:
  slot: staging
  prior_image: examples/test_image.bin

success_criteria:
  vtor_in_slot: exec
  max_reset_vector_offset: 248

expect:
  should_find_issues: true
  control_outcome: wrong_image
```

To set the tail between the smaller image and the prior image to zero:

```yaml
residual_image:
  slot: staging
  prior_image: examples/test_image.bin
  fill_pattern: 0x00

success_criteria:
  vtor_in_slot: exec
  max_reset_vector_offset: 248
```

## Pre-boot state and update triggers

### Raw writes

`pre_boot_state` writes specific 32-bit values to NVM addresses before the bootloader runs. Use this to set up metadata, trailer flags, or any state the bootloader reads:

```yaml
pre_boot_state:
  - { address: 0x000F8000, u32: 0x00000001 }
  - { address: 0x000F801C, u32: 0x4743989A }
```

### Declarative triggers

For MCUboot, `update_trigger` generates the correct trailer bytes automatically:

```yaml
# Upgrade: write GOOD magic to staging trailer (triggers TEST swap)
update_trigger:
  type: mcuboot_trailer_magic
  slot: staging

# Revert: GOOD magic + copy_done=1 on exec (triggers REVERT)
update_trigger:
  type: mcuboot_trailer_magic
  slot: exec
  copy_done: 1
```

MCUboot builds with `BOOT_MAX_ALIGN` larger than 8 use a different trailer magic encoding. Set `max_align` to match your MCUboot configuration:

```yaml
update_trigger:
  type: mcuboot_trailer_magic
  slot: staging
  max_align: 32
```

Default is 8. The value must fit in a 16-bit field (max 65535). When set, tardigrade generates the align-aware magic bytes (`struct.pack("<H", max_align)` + fixed suffix) instead of the default 4-word GOOD magic. Additional optional MCUboot/wolfBoot trailer fields include `image_num` (4-bit image index combined with `swap_type` into `swap_info`), `unprotected_tlv_sizes` (u32 trailer field placed ahead of `swap_info`), and `hdr_len` (custom header length for non-default image headers).

### Automatic trigger discovery

If you do not want to hand-seed trailer bytes, set `update_trigger: auto` (execute mode only):

```yaml
update_trigger: auto
```

Automatic trigger discovery runs only when `update_trigger: auto` is set, `evaluation_mode: execute` is active, and neither `pre_boot_state` nor `update_sequence` is configured; an omitted `update_trigger` does not enable discovery. Before the real calibration run, it tries a short trigger cascade until one strategy produces real slot data movement (or writes to explicitly declared `metadata_fault_regions`):

1. No trigger
2. Trailer magic only
3. Trailer magic + swap metadata
4. Offset image placement + trailer magic
5. Offset image placement + trailer metadata

MCUboot profiles also get a compiled flash-map and erase-sector-layout preflight first. If the ELF's built-in slot layout does not match the profile's declared slots, tardigrade stops early instead of brute-forcing triggers against the wrong geometry. Nonuniform or partially covered erase-sector geometry is retained as an advisory diagnostic and may be intentional for geometry-specific regression profiles. When a profile uses `MCUBOOT_SWAP_USING_OFFSET` and sizes `staging` one full erase sector larger than `exec`, set `bootloader.algorithm: swap-offset` so the sector-layout preflight accepts that one-sector-larger secondary slot without emitting the mismatch advisory while still flagging any other slot asymmetry. Supported `bootloader.algorithm` values are `swap-offset`, `swap-move`, `swap-scratch`, `overwrite-only`, `direct-xip`, and `ram-load`.

Discovery normally requires evidence of slot data movement. When bounded
trace evidence is unavailable, it can use the exact target-content evidence
described in [Fault injection model](how-it-works.md#fault-injection-model).
If every strategy fails, the audit reports
`INCONCLUSIVE — could not trigger firmware update`. See
[Replay of discovered triggers](installed-command.md#profiles-with-update_trigger-auto)
for the evidence needed to reconstruct the chosen setup.

Use explicit `pre_boot_state`, an explicit `update_trigger:` mapping, or omit `update_trigger` when you need a specific seeded state or no auto-discovery (for example, a resume-from-interrupted-swap scenario).

## Success criteria

How tardigrade decides if the device recovered after a fault.

### VTOR detection (recommended default)

```yaml
success_criteria:
  vtor_in_slot: exec
```

After the recovery boot, tardigrade polls the ARM VTOR register. If it points into the `exec` slot, the device booted correctly. Use `vtor_in_slot: any` if booting to either slot is acceptable (e.g., rollback to staging is a valid recovery).

`vector_table_offset` adjusts for bootloaders that place the vector table after a header:

```yaml
success_criteria:
  vtor_in_slot: exec
  vector_table_offset: 0x400 # nxboot: 1KB image header
```

When the same profile runs against images built by different toolchains, `vector_table_offset: image_header` reads the offset from the MCUboot `ih_hdr_size` of the image expected to boot (`success_criteria.expected_image`, otherwise `images.staging`) when the profile loads. Zephyr links an MCUboot application's vector table at `CONFIG_ROM_START_OFFSET`, which is also the signed header size: `0x200` on Zephyr 3.7, `0x400` for STM32 on current Zephyr. Loading fails if that image is missing or has no MCUboot header.

When a profile declares `vector_table_offset`, the runtime runner checks that offset on the clean control and on every fault point in Phase 2. For `vtor_in_slot`, the runner requires the captured VTOR register to equal `slot_base + vector_table_offset` and records the expected and actual VTOR addresses in `signals.failure_reason` on mismatch. For `pc_in_slot`, the runner requires the captured sticky PC to fall at or above `slot_base + vector_table_offset` and below `slot_end`, rejecting any PC that lands inside the leading header bytes. When a profile omits `vector_table_offset`, the runner keeps the in-slot range check from `slot_base` to `slot_end` for both `vtor_in_slot` and `pc_in_slot`.

The reset vector table is part of the fault surface when `bootloader.entry`
lies inside the selected fast or direct-MRAM fault backend. On those paths,
tardigrade reads the initial SP and PC after installing the restored persistent
image, so an interrupted vector-table write can produce a `no_boot` result.
This does not apply when the table is in separate boot ROM, and the slow
`nvm_ctrl` recovery path does not currently provide this guarantee. Keep an
updatable table outside the programmed region when the hardware layout permits
it; otherwise include its writes in the campaign.

The [interrupted reset-vector example](../examples/recovery_vector_fault/README.md)
declares the fixture's write cut directly in `fault_sweep.points`.

### Marker address

For bootloaders that don't relocate VTOR, check a specific memory address after boot:

```yaml
success_criteria:
  marker_address: 0x0000C014
  marker_value: 0x00000001
```

Before every recovery boot, tardigrade fills `memory.sram` with zero so this
criterion can pass only when the recovered firmware writes the marker. An
explicit list can declare additional volatile ranges outside that main
interval:

```yaml
memory:
  sram: { start: 0x20000000, end: 0x20020000 }
  volatile_regions:
    - { name: retained_ram, base: 0x21000000, size: 0x1000 }
```

Use `volatile_regions: auto` to discover every `Memory.MappedMemory`
registration on the live Renode system bus. An `auto` entry can also be mixed
with explicit entries:

```yaml
memory:
  sram: { start: 0x20000000, end: 0x20020000 }
  volatile_regions:
    - auto
    - { name: external_scratch, base: 0x60000000, size: 0x10000 }
```

Auto discovery excludes the persistent-memory backend, the VMA and distinct
LMA ranges of every nonempty bootloader ELF `PT_LOAD`, and all retained
regions. Retained subranges are subtracted from larger discovered windows.
Each result row and `summary.runtime_sweep` record the exact list as
`resolved_volatile_regions`, including each region's `base`, `size`, `name`,
and whether its `source` was `auto`, `explicit`, or `memory.sram`. This
resolution happens against the loaded machine, so it also includes memory
added by platform includes. Explicit entries remain authoritative when mixed
with `auto`; only retained subranges are removed from them. A profile that uses
only an explicit list keeps the previous clearing, reporting, and
Robot-variable behavior.

A volatile range resets to zero. Memory that stands in for registers whose
hardware reset value is not zero can name what a reset leaves instead:

```yaml
memory:
  sram: { start: 0x20000000, end: 0x20020000 }
  volatile_regions:
    - auto
    - { name: status_latches, base: 0x21000000, size: 0x40, fill: 0xFF }
    - { name: config_shadow, base: 0x21000100, size: 0x40, fill_file: fixtures/config_shadow_reset.bin }
```

`fill` is one byte written across the region. `fill_file` is a file whose
bytes are written from the region base; it holds at least one byte and at most
the region size, and never more than 4096 bytes. Bytes past the end of the file
take `fill`. The path resolves like the profile's other input files. A region
with a fill must lie outside `memory.sram`, which always resets to zero. Both
keys default to the zero fill, and both apply wherever the region is cleared: the
power-on reset that starts a point, the reset after a cut, and every follow-up
boot cycle. With `auto`, an explicit entry is how a discovered range gets a
fill: the entry stays authoritative over its bytes and discovery adds only the
rest of the mapping, zero-filled. A piece left after subtracting a retained
range keeps the fill of the bytes it covers, also a piece that lies past the
end of a short image. `resolved_volatile_regions` records `fill` on every
region and piece that states reset contents and `fill_data` (the file's bytes
in hex) where an image reaches it; a standalone reproducer bundle writes the
same contents and applies the same rule to `retained_regions` bytes (kept
across a warm reset, their own fill after the power-loss cut), and
`scripts/reset_domain.py` emits the fill for its reset include.

A region that sets `fill` or `fill_file` states its reset contents for every
byte it covers, also when the fill is an explicit `0` and also for the bytes
after a short image; a region that omits both keeps the zero clear and the
judgment it always had. A profile is refused when such a region covers
`success_criteria.marker_address` (or a phase's marker) in whole or in part
and every marker byte it writes equals the corresponding byte of
`marker_value`, because the reset alone could then satisfy the marker. For a
marker that such a region overlaps, the runtime also reads the marker after
every reset of a fault point, once the retained bytes are back in place. A
match on any of those resets is recorded in
`signals.recovery_marker_written_by_reset` (`reset_kind` names the reset) and
makes the row inconclusive, whatever a later reset leaves. A marker that
cannot be read after one of those resets makes the row inconclusive in the
same way (`recovery_marker_clear_unverified`).

At the first recovery boundary for each point, tardigrade verifies that clearing
removed any preexisting matching value from a marker inside one of these
volatile ranges. If the value still matches after the clear, the point is
reported as inconclusive with `error_kind: recovery_marker_preexisting`.
Markers outside the declared volatile ranges, such as flash metadata fields,
are not subject to this precondition. Recovery also probes both ends of every
declared range before clearing so an unmapped or non-writable range fails closed.

The [volatile marker example](../examples/volatile_marker_recovery/README.md)
requires a missing success marker after the recovery reset. It demonstrates
both progress-stall detection and a profile that stops at the terminal handler.

### Power loss in a live reset check

A loaded machine can model a full loss of supply, a firmware software reset,
and a watchdog timeout. Generate its monitor setup from a profile and include
the resulting file once, after loading the base platform and before booting.

```sh
python3 scripts/reset_domain.py examples/reset_cause/stm32f4.yaml reset.resc
```

```renode
include @reset.resc
powerDomain PowerCycle
```

```yaml
memory:
  sram: {start: 0x20000000, end: 0x20010000}
  volatile_regions:
    - {name: second_bank, base: 0x21000000, size: 0x1000}
  retained_regions:
    - {name: noinit, base: 0x20000081, size: 7, fill: 0xa5}
  vbat_present: true
```

On a cut, the live reset domain fills main SRAM and additional volatile banks
with zero. A retained range overrides the fill on the exact bytes it covers.
A separate retained bank is also valid. The optional fill is one byte and
defaults to zero, a reproducible representative of lost RAM contents. Ordinary
machine resets retain bytes in these memory mappings. Retained ranges must be
disjoint and each span must fit one memory-backed mapping. Declare RAM
addresses only. VBAT controls the RTC backup registers and, on F4 and H7,
the dedicated 4 KiB backup SRAM. This option assumes the backup supply and
regulator are available throughout the cut.

The register overlays cover the following reset sources and retention domains.

| Platform | Register behavior | Reference |
| --- | --- | --- |
| nRF52840 | Sticky, write-one-to-clear RESETREAS. The two eight-bit GPREGRET registers survive software reset and clear on pin reset, watchdog reset and power loss. | nRF52840 Product Specification, POWER, “Reset behavior”, “RESETREAS”, “GPREGRET”, “GPREGRET2” |
| STM32F103 | RCC_CSR flags and BKP_DR1 through BKP_DR10 on the medium-density device. | RM0008, “Control/status register (RCC_CSR)” and “Backup data register x (BKP_DRx)” |
| STM32F4 | RCC_CSR flags, RTC_BKP0R through RTC_BKP19R and backup SRAM. | RM0090, RCC “Clock control & status register”, PWR “Battery backup domain”, RTC “Backup registers” |
| STM32H743/753 | RCC_RSR and its C1 alias, RTC_BKP0R through RTC_BKP31R and backup SRAM. | RM0433 §§8.4.4, 8.7.39 and RTC “Backup registers” |
| STM32L476 | RCC_CSR flags and RTC_BKP0R through RTC_BKP31R. | RM0351, RCC “Control/status register”, PWR “VBAT operation”, RTC “Backup registers” |

A peripheral can implement `IPowerLossAware`. The domain pauses the machine,
calls `PowerLost(vbatPresent)` on registered listeners, resets the machine once,
and calls `PowerRestored()` before resuming. Untagged resets take the warm
path. `powerDomain ResetFromPin` models a pin reset. The built-in watchdog
timeout and Cortex-M AIRCR software request supply their own causes.
`powerDomain BootResetKinds` lists the initial power-on and every subsequent
reset in order. The register overlays own the bus read/write hooks on their
POWER/CLOCK, RCC and extended RTC register blocks.

The fault sweep automatically loads the matching reset-domain overlay on
supported platforms, drives `IPowerLossAware` (`PowerLost` before `machine
Reset`, `PowerRestored` after) on every power-loss cut while keeping in-run
software/watchdog resets and follow-up boot cycles on the warm reset path,
applies `retained_regions` and `vbat_present`, and records `reset_kind` and
`boot_reset_kinds` on every sweep result and boot cycle. When a profile
declares `retained_regions` or `vbat_present`, trace replay is disabled so
Phase 1 CPU execution populates SRAM and backup/retention registers before each
cut. To exercise both the standalone monitor check and the full fault sweep on
`examples/reset_cause`, build `examples/reset_cause` with `make` and run
`renode-test tests/power_reset.robot` or `python3 scripts/audit_bootloader.py
--profile examples/reset_cause/nrf52840.yaml`.

### Memory checks

Verify multiple memory locations after execution. Useful for firmware-level harnesses that report results through SRAM:

```yaml
success_criteria:
  memory_checks:
    - address: 0x20010000
      expected_value: 0x00000001
      op: eq
    - address: 0x40002000
      op: nonzero           # OTP region should have fuses blown
    - address: 0x20010004
      expected_value: 5
      op: ge                 # popcount >= 5
```

Supported `op` values are `eq` (default), `ne`, `ge`, `le`, and `nonzero`.
`width` selects a 1-, 2-, or 4-byte read and defaults to 4 bytes. An optional
`mask` selects the bits to compare in the read value and `expected_value`.
By default the comparison uses all bits in the selected width.

#### Image-specific addresses and symbols

Add `image` to a memory or config check when its address or expected value
belongs to one build. Without `allowed_images`, `symbol` resolves once from
`symbols_elf` (falling back to `bootloader.elf`) and then behaves exactly like
the equivalent fixed-address check: it needs neither image hashing nor execute
mode. With `allowed_images`, each address comes from the image itself if it
is an ELF, or from the image path with the suffix replaced by `.elf`.
See [Pinning image and ELF contents](#pinning-image-and-elf-contents).
The booted-slot digest selects the matched image. Tardigrade evaluates that
image's checks alongside unscoped fixed-address checks.

```yaml
success_criteria:
  pc_in_slot: exec
  image_hash: true
  image_hash_slot: exec
  allowed_images: [exec, staging]
  memory_checks:
    - {address: 0x20000040, expected_value: 1}
    - {image: exec, address: 0x20000200, expected_value: 1}
    - {image: staging, address: 0x20000300, width: 1, expected_value: 2}
    # Or resolve one symbol across every allowed image's sibling .elf:
    # - {symbol: alive, op: nonzero}
```

Which form to prefer:

- **Prefer `symbol` without `image`** (`- {symbol: alive, op: nonzero}`) when
  a single symbol source defines the address, or when all allowed images define
  the same symbol with the same pass condition and keep an unstripped `.elf`
  next to the binary (`old.elf` alongside `old.bin`).
- **Prefer per-image `image` checks** (`image` with `address` or `symbol`) when
  the expected value, width, mask, or operator differs per build (for example,
  version `1` in `exec` vs version `2` in `staging`), when only one build
  defines the variable, or when no `.elf` symbol table is available.
- **Prefer an unscoped `address` check** only for a fixed register or a fixed
  shared-RAM ABI address that is identical in every allowed build.

Image scoping and per-image symbol resolution require execute mode and distinct
digests for the allowed images. A fault-type override must keep image hashing
enabled only when the base criteria contain image-scoped checks. Unscoped
symbol checks are resolved to an address while loading the profile, may also be
used in fault-type overrides, and retain both the symbol and resolved address in
the report. If a boot lacks an allowed digest match, image-specific checks are
skipped and the boot cannot pass the content criteria.

With scoped checks, observing slot execution starts polling the applicable
memory checks within the boot budget. `terminal_after_reset` also requires
reset evidence before a terminal sample. Reports record the digest match in
`signals.matched_allowed_image` and the observed checks in
`signals.success_checks`. A `memory_checks_unmet` outcome includes the image
name and the failed reads in `signals.failed_memory_checks`.

The per-image example links the same application at two different liveness
addresses. Build it and run the erase sweep with the commands below.
[Example profile](../examples/per_image_success/profile.yaml)

```sh
make -C examples/per_image_success
python3 scripts/audit_bootloader.py --profile examples/per_image_success/profile.yaml --output /tmp/per_image_success.json
```

The unfaulted control finishes the update and matches `staging`. The first
erase cut preserves the old image byte for byte and matches `exec`. Run
`examples/per_image_success/profile_old_liveness_unmet.yaml` to observe a
valid old image that never sets its liveness flag.

### Image hash

Verify the correct image ended up in the slot (catches wrong-image bugs like PR #2199):

```yaml
success_criteria:
  vtor_in_slot: exec
  image_hash: true
  expected_image: staging # after upgrade, exec should contain what was in staging
```

If more than one declared image is a safe recovery result, use
`allowed_images` instead of `expected_image`:

```yaml
success_criteria:
  vtor_in_slot: exec
  image_hash: true
  allowed_images: [exec, staging]
```

The list must be nonempty, contain unique names from `images`, and cannot be
combined with `expected_image`. The runtime accepts only an exact digest from
the list and records the matched image name. A mixed or unknown image remains
a failure. Trigger discovery also rejects an unchanged starting image when it
is merely one member of the allowed set; discovery still has to demonstrate
the configured update effect.

#### What `image_hash` hashes

The digest covers the first *extent* bytes of the slot. The extent depends on the kind of image:

| Image kind | Bytes hashed | `image_hash_extent_source` |
| --- | --- | --- |
| MCUboot image: the image file or the slot begins with `IMAGE_MAGIC = 0x96F3B83D` and carries a valid `IMAGE_TLV_INFO_MAGIC = 0x6907` block | header, payload, protected TLVs and the unprotected TLV area: `ih_hdr_size + ih_img_size + ih_protect_tlv_size + it_tlv_tot`. The slot trailer is never included. | `mcuboot_header` |
| Raw image (no MCUboot header), erase geometry known, no configured image has content in the slot's last erase sector | the slot minus its last erase sector, where swap-style bootloaders keep their status. Geometry comes from `memory.erase_regions`, `persistent_state_layout.erase_regions`, an explicit `memory.page_size`, or the platform `.repl`. | `last_erase_sector` |
| Raw image, erase geometry known, a configured image has content in the last erase sector | the length of the longest configured raw image file | `image_size` |
| Raw image, no erase geometry | the length of the longest configured raw image file | `image_size` |
| No image file available and no geometry | the whole slot | `slot` |

A raw image that fills its slot is therefore hashed to its last byte. Nothing is subtracted from a slot on the assumption that a trailer might be there.

"Configured images" are all entries of `images` (or the phase's `start_images`) that exist and have no MCUboot header. One extent is used for all of them, because the runtime computes one digest of the slot and compares it with each candidate; a shorter image is padded with the erased-memory byte up to the extent, as described below. Trailing erased bytes of an image file do not count as content when deciding whether an image reaches into the last erase sector.

`success_criteria.image_hash_extent` states the extent for raw images instead:

```yaml
success_criteria:
  image_hash: true
  image_hash_extent: slot   # auto (default) | slot | image | <byte count>
```

- `slot`: the whole slot. Use this when everything in the slot matters, including bytes after the image, for example to catch a tail left behind by a longer previous image.
- `image`: the length of the longest configured raw image, even when erase geometry would allow the last-sector reserve.
- a byte count such as `0x5000`: exactly that many bytes (`image_hash_extent_source: profile`).

The option does not change the extent of an MCUboot image. It also applies to the digest of `approved_image_running`.

The loader refuses a profile, when it prepares a run or an `export-repro` bundle, if the hash would leave out part of a configured raw image:

- an image file longer than the slot its digest is compared in (`image_hash_slot`, default `exec`, or every declared slot when `image_hash_slot: any`, plus the `approved_image_running` slot);
- an image with content beyond a stated byte count;
- a stated byte count larger than that slot.

An MCUboot image file may be longer than its hashed extent: the bytes after the TLV area are padding or a pre-built trailer, and the header states where the image ends.

The extent is resolved once on the host by `ProfileConfig.image_hash_extents` and handed to every evaluator: the in-emulator sweep (`IMAGE_HASH_EXTENTS`), the offline MCUboot state evaluator and the standalone reproducer written by `tardigrade export-repro` (`success_criteria.image_hash_extents` in its config). Each of them only decides for itself whether the slot currently holds an MCUboot header. The control result and every point that evaluated a hash record `image_hash_actual`, `image_hash_slot`, `image_hash_extent` and `image_hash_extent_source` in `signals`; the report repeats them in the control summary and in each failure record, and the reproducer writes them to `result.json`.

In execute mode, use `image_hash_slot: any` to check the digest of the slot
that booted. The same `expected_image` or `allowed_images` applies in every
permitted slot. To require a specific slot in the clean control and allow
fallback after a fault, set `vtor_in_slot` to that slot and override it to
`any` for the relevant fault types.

When an image binary is shorter than the slot's hash extent, image digests (in the loader, `sweep.py`, `trigger_discovery.py`, and writeback reconstruction) pad the tail with the erased-memory byte:

1. If `memory.erase_fill` (`0x00`–`0xFF`) is set in the profile, that byte is used.
2. Otherwise, MRAM backends (`mram`, `mramTracker`, or any platform/peripheral resolved as MRAM) pad with `0x00` (the bundled MRAM peripherals' default), and all other backends pad with `0xFF`.
3. At runtime, before images load, `run_runtime_fault_sweep.py` compares the active padding byte against the live backend's `EraseFill` and stops with an error naming `memory.erase_fill` and both values if they differ.

`image_hash` is evaluated only in `fault_sweep.evaluation_mode: execute`. When `evaluation_mode` is omitted, executable platforms default to `execute` and pure-NVMemory platforms default to `state`. State mode models a two-slot direct staging-to-exec copy without running the bootloader after the cut and judges the result by its vector table alone, so a digest declared there produces no evidence (and multi-slot layouts are rejected in state mode). The loader refuses `image_hash` in state mode, and the clean-control gate requires hash evidence only from execute-mode controls.

### Approved image running

`vtor_in_slot`, `pc_in_slot`, and `image_hash` check parts of boot handoff separately. `approved_image_running` combines slot content identity, executable-code bounds, and post-handoff execution stability into a single execute-mode criterion:

```yaml
success_criteria:
  vtor_in_slot: exec
  approved_image_running:
    slot: exec
    images: [staging] # or [exec, staging] when rollback to the old image is also safe
    dwell_s: 0.25     # optional; defaults to 0.25s of emulated execution
```

A point passes `approved_image_running` only when all three parts hold:

1. **Digest (`digest`)**: The SHA-256 digest of `slot` matches one of the declared `images` (`images.<name>`), with no uncorrectable MRAM words in the slot. The matched image name is recorded in `matched_image`.
2. **Executable extent (`extent`)**: The CPU's program counter lies inside the matched image's executable code range `[slot_base + code_offset, slot_base + code_offset + code_size)`, computed from the image binary:
   - For MCUboot images (`IMAGE_MAGIC = 0x96F3B83D` with a valid TLV block), `code_offset` is `ih_hdr_size` and `code_size` is `ih_img_size`, excluding both the leading MCUboot header `[0, ih_hdr_size)` and the trailing protected/unprotected TLV region and erased or stale slot tail.
   - For raw non-MCUboot binaries, `code_offset` is `0` and `code_size` is the artifact file size, excluding any unprogrammed tail of a larger slot.
3. **Post-handoff dwell (`dwell`)**: After first meeting both `digest` and `extent`, the CPU continues executing inside `[slot_base + code_offset, slot_base + code_offset + code_size)` for `dwell_s` of emulated time (default `0.25` seconds) with no in-run reset, CPU lock-up, Cortex-M fault exception (`IPSR` 2–6: NMI, HardFault, MemManage, BusFault, UsageFault; `CFSR`, `HFSR`, or `HardFault`/`BusFault` vector entry), PC excursion outside the executable extent, or slot digest change.

The default `dwell_s: 0.25` (250 ms = five default 50 ms Phase 2 slices) is derived from in-tree firmware and runner timings: it is 50× the legacy 5 ms `vtor_in_slot` post-capture settle window, 2.5× the 100 ms `no_boot_min_emulated_s` threshold, and longer than both the 37 ms post-reset startup delay (`1,850,000` loops at 100 MIPS) and the 165 ms delayed-fault/reset window (`8,250,000` loops) in `examples/runtime_self_update_delayed/app.c` and `examples/deliberate_crash_report/app.c`.

`approved_image_running` requires `fault_sweep.evaluation_mode: execute`. Loading a profile (or running a sweep) with `approved_image_running` in `evaluation_mode: state` is rejected with an error because state mode does not execute the CPU and cannot produce digest, extent, or dwell evidence.

Every evaluated point records `signals.approved_image_running` (mirrored at top-level `result.approved_image_running`) with `ok`, `failed_part` (`"digest"`, `"extent"`, `"dwell"`, or `null` when `ok` is `true`), `matched_image`, `required_dwell_s`, `observed_dwell_s`, and detailed `digest`, `extent`, and `dwell` sub-records.

### Boot register values

Capture and verify hardware register state at boot time. Useful for checking MPU configuration, peripheral lock bits, or clock settings:

```yaml
boot_registers:
  - { address: 0xE000ED94, name: mpu_ctrl }
  - { address: 0xE000ED9C, name: mpu_rbar }
  - { address: 0xE000EDA0, name: mpu_rasr }

success_criteria:
  vtor_in_slot: exec
  boot_register_values:
    mpu_ctrl: 0x00000007 # MPU enabled, PRIVDEFENA, HFNMIENA

invariants:
  - boot_registers_match
```

Registers are captured at VTOR detection time and saved in the row as `signals.boot_register_snapshot`. The comparison with the expected values is made by the `boot_registers_match` invariant, on rows whose `boot_outcome` is `success`, so list it under `invariants`. `tardigrade report --rejudge` makes the same comparison on the saved snapshot.

With `fault_sweep.boot_cycles` above 1, each boot of a row saves its own snapshot under `boot_cycles[].signals`, and the invariant compares every one of them whose own `boot_outcome` is `success`. A wrong value that the row's own boot did not have is reported with the cycle it was read on, as in `mpu_ctrl: expected 0x00000007, got 0x00000005 (boot cycle 1)`, and `details.mismatches[].boot_cycles` lists the cycles for every mismatch.

The values are compared after a boot has been judged; no boot waits for them. `terminal_after_reset`, `allow_fault_after_success` and `fault_sweep.calibration_stop.success_criteria` each require a success check that the runtime evaluates while the boot runs, and `boot_register_values` is not accepted as that check.

A profile that sets `boot_register_values` is refused at load unless a row is compared with the values:

- `invariants` lists `boot_registers_match`, or the `strict` preset, which includes it.
- Each name under `boot_register_values` is the `name` of a `boot_registers` entry.
- `fault_sweep.evaluation_mode` is `execute`. State evaluation does not execute the boot, so it captures no register, and `--evaluation-mode state` is refused for such a profile.
- The values are in the `success_criteria` block the rows are judged by. With an `update_sequence` that is the block of the `fault_injection` phase: its own, or the top-level block when the phase has none. The registers of a clean phase are not compared, so values in a clean phase's own block are refused. In a `multi_component` profile it is each component's own block, compared under the top-level `invariants` and `boot_registers`.

#### Pre-writes for banked registers

Some registers (e.g., MPU_RBAR and MPU_RASR on ARMv6-M) are banked -- the value returned depends on which region MPU_RNR currently selects. Use `boot_register_pre_writes` to write specific values before the capture reads:

```yaml
boot_register_pre_writes:
  - { address: 0xE000ED98, value: 0x00000000 } # select MPU region 0

boot_registers:
  - { address: 0xE000ED94, name: mpu_ctrl }
  - { address: 0xE000ED9C, name: mpu_rbar }
  - { address: 0xE000EDA0, name: mpu_rasr }
```

Each entry is written via `bus.WriteDoubleWord` before any register reads occur.

### Config checks

Verify arbitrary memory locations after boot — useful for checking peripheral registers, config regions, or status flags:

```yaml
success_criteria:
  config_checks:
    - { address: 0x40001030, expected: 0x00000001 } # exact match
    - { address: 0x20000100, nonzero: true } # any nonzero value
    - { address: 0x20000200, range: { min: 1, max: 255 } } # range check
    - { address: 0x40002000, mask: 0x0F, expected_masked: 0x05 } # masked bits
```

### Reset-gated success terminals

An application that performs its own update can execute from the `exec` slot
before copying starts. For these targets, an ordinary `pc_in_slot` terminal is
premature. Require an in-run reset and the complete configured success checks:

```yaml
success_criteria:
  pc_in_slot: exec
  image_hash: true
  image_hash_slot: exec
  allowed_images: [exec, staging]
  terminal_after_reset: true
  memory_checks:
    - { address: 0x20000200, expected_value: 1, op: eq }
    - { address: 0x20000204, expected_value: 1, op: ge }
```

With `terminal_after_reset: true`, runtime execute-mode sweeps do not stop on
pre-reset PC or VTOR evidence. Tardigrade subscribes directly to Renode's
`IMachine.MachineReset` (`machine_reset`) and `IMachine.PeripheralReset`
(`cpu_reset` when the reset peripheral is `sysbus.cpu`) events so a reset is
observed regardless of whether the CPU restarts through `bootloader.entry` or
directly from an application vector table, and regardless of `phase1_time_slice`.
Boot-entry re-entry (`boot_entry_reentered`), instruction-counter drops
(`instruction_counter_reset`), and pre-observation recovery resets
(`recovery_reset_before_observation`) remain active as corroborating sources,
and any pre-reset sticky PC/VTOR state is cleared when an in-run reset fires.

After the reset is observed, Tardigrade separates decisive content evidence
from reachable `memory_checks`:

- **Content evidence** (image hash, markers, rollback state, otadata
  expectations, reset-vector offset, config checks, and bootloader integrity)
  remains terminal as soon as post-reset execution is live: a content mismatch
  stops immediately with `wrong_image` (`outcome_terminal_after_reset(wrong_image)`)
  instead of being masked by a later budget timeout.
- **Reachable `memory_checks`** are polled on every sample after the reset. The
  run stops with `success` (`success_terminal_after_reset`) on the first sample
  where both content criteria and all `memory_checks` hold. If the emulation or
  instruction budget expires with valid content and `memory_checks` never all
  true, the run ends with `post_reset_checks_unmet` and reports the dedicated
  `memory_checks_unmet` outcome naming every failed check in
  `signals.unmet_memory_checks`, `signals.failed_memory_checks`, and
  `signals.failure_reason` (neither `wrong_image` nor `timeout`).

Reports expose reset and post-reset check timing in
`phase1_reset_observation` / `phase2_reset_observation` (and in
`summary.runtime_sweep.control`): `reset_emulated_s` (exact virtual time of the
reset event), `observed_at_iter` / `observed_at_emulated_s` (first sample after
reset), `post_reset_samples`, `checks_first_held_at_iter` /
`checks_first_held_at_emulated_s`, `checks_held_after_reset_s`, and
`checks_held_after_reset_observed_s`. During an active calibration or fault
run, `run_runtime_fault_sweep.py` enables `PreserveCountersAcrossReset` on the
flash backend so write indices stay monotonic across the firmware's in-run
reset.

See `examples/runtime_self_update/profile.yaml` and
`examples/runtime_self_update_delayed/profile.yaml` for complete vendor-neutral
fixtures (including direct application-vector reset and delayed post-reset
liveness).

### Deliberate fault after success

By default, an active Cortex-M fault exception (`IPSR` 2–6: NMI, HardFault,
MemManage, BusFault, UsageFault) or a CPU stopped at
a distinct `HardFault`/`BusFault` vector entry (one that does not share the
`Reset` vector entry) classifies the boot as `hard_fault` on every cycle, even
if the profile's success checks had already held before the fault. Idling in a
handler shared by both `Reset` and `HardFault` with no active fault exception
is not classified as `hard_fault`. This catches delayed crashes from lazy data
reads or post-boot corruption without false-positiving on minimal vector tables.

If a firmware deliberately enters a fault handler after its success checks have
held (for example to write a persistent crash record and spin), opt in
explicitly under `success_criteria`:

```yaml
success_criteria:
  pc_in_slot: exec
  image_hash: true
  image_hash_slot: exec
  expected_image: exec
  allow_fault_after_success: true
  memory_checks:
    - { address: 0x20000200, expected_value: 1, op: eq }
    - { address: 0x20000204, expected_value: 5, op: ge }
```

`allow_fault_after_success: true` requires `evaluation_mode: execute` and at
least one observable `success_criteria` check. When opted in, Tardigrade
suppresses the `IPSR` 2–6, `HardFault`/`BusFault` vector-entry, and active
fault-handler `CFSR`/`HFSR` escalation only when **all** of the following hold:

- Every configured success check held outside a fault exception before the
  active fault began (and no configured criterion was skipped on a follow-up
  cycle).
- All configured success checks still hold at run end.
- The CPU remains in the post-success fault exception (`IPSR` 2–6) if `CFSR` or
  `HFSR` is nonzero (a fault that returned to thread mode leaving sticky
  `CFSR`/`HFSR` set on ARMv7-M/v8-M still classifies as `hard_fault`).
- No fault earlier in the same boot was entered before the success checks first
  held (or was triggered by an `uncorrectable` read) while `CFSR` or `HFSR` is
  nonzero at run end. Such a fault is remembered for the boot in
  `recovery_execution.fault_timing.first_fault_without_checks_held` even after
  its handler returns; because its sticky status bits cannot be told apart from
  those of the post-success handler, the run classifies as `hard_fault` with
  `recovery_execution.earlier_fault_not_suppressed: true`. With `CFSR` and
  `HFSR` both zero at run end (and on ARMv6-M, which has neither register) the
  post-success fault is still suppressed.
- The active fault was not triggered by an `uncorrectable` MRAM read (uncorrectable
  NVM reads are never suppressed).

Follow-up boot cycles (`boot_cycles > 1`) evaluate the same per-boot criteria
(`memory_checks`, `config_checks`, `bootloader_integrity`, volatile/non-slot
markers, and `image_hash`) as cycle 0. Only cycle-0-specific state assertions
that legitimately change on an unconfirmed reboot (`otadata_expect` — whose
evaluation scope can also be pinned to `otadata_expect_scope: always` [default]
or `control` — a static in-slot header `marker_address` without
`boot_cycle_hook`, or the staging-only restriction of `image_hash` when an
unconfirmed upgrade reverts to the initial `exec` image) are relaxed on
follow-up cycles, and a skipped criterion never counts as held for post-success
fault suppression. `boot_register_values` are compared with the registers of
every cycle by the `boot_registers_match` invariant.

See `examples/deliberate_crash_report/profile.yaml` and its companion variant
profiles for complete examples.

## Fault sweep configuration

### Basics

```yaml
fault_sweep:
  mode: runtime
  evaluation_mode: execute # full recovery boot (vs "state" for NVM-only inference)
  max_writes: auto # calibrate automatically
  run_duration: "2.0" # seconds of emulation for calibration
  max_step_limit: 20000000 # optional explicit CPU instruction limit
```

In `evaluation_mode: execute`, `max_writes: auto` calibrates the firmware's NVM program-operation count in the same units as live cut indices. In `evaluation_mode: state`, `max_writes: auto` derives the write count from slot geometry (`exec.size // write_granularity`) without running the firmware. Set a fixed number if you know it.

`max_writes_cap` (default 100000) is a safety ceiling for enumerated write
indices, including an explicit integer `max_writes`. Execute-mode automatic
calibration refuses measured totals above the cap or evidence that the count
was truncated by it, including trigger-discovery and cached calibrations. Raise the cap and recalibrate, or
choose an explicit integer bound for a deliberately partial campaign.
An automatic calibration that completed with its total equal to the cap is
accepted. Explicit integer bounds and geometry-derived state-mode counts can
exceed the cap and produce a partial plan. In a single-profile audit, that
truncation records `summary.runtime_sweep.writes_cap`, sets
`summary.has_warnings: true`, and appends a warning naming the uncut requested
range. Multi-component sweeps apply each component's cap independently, log
the reduction and retain its pre-cap count under `calibrated_writes`; they do
not produce this single-profile warning field.

Set `max_writes_cap` at or above the complete calibrated program count
when an automatic plan must span the whole update.

The bundled STM32F4 updates that exceeded their former limits use a safety
cap of 1000000 operations, leaving room for copy and metadata programs.
The move-revert self-test intentionally uses a 512-operation cap with a
256-operation explicit bound to keep its smoke campaign bounded; it does
not claim whole-update fault coverage.

Generated NuttX nxboot profiles use a 1000000-operation safety cap to cover
the complete update with room for copy and metadata programs. This does not
change the schema default for other profiles.

`max_writes` and `max_writes_cap` bound the write indices the sweep enumerates. A cut that `swap_progress` or `security_state_erase` takes from the clean trace, or that a multi-fault stage names, can lie past both. It interrupts the write its index names all the same: cut `N` lets writes `1..N` of that boot complete and interrupts write `N + 1`, in trace replay and in a live run alike. A cut index past the last write of the boot does not fire.

On mapped STM32F4 platforms, calibration and live cuts count each completed
programming window (`PG` set and then cleared),
including byte programs that leave the stored value intact. Several programs
within the same aligned word have separate indices; their trace records carry
that word's post-state at each index. Calibration refuses `max_writes: auto`
when its count-only and traced passes produce different operation totals.
Use an explicit integer `fault_sweep.max_writes` for such a controller or mode.
Raw calibration output includes `calibration_capped`: it is true when a
program beyond the safety cap was observed or trigger discovery truncated the
count to the cap. Automatic bounds refuse that evidence and name
`fault_sweep.max_writes_cap` to raise before recalibrating. A completed update
with a total equal to its cap is accepted when `calibration_capped` is false.
The cap alone does not terminate CPU calibration; completion criteria and
execution limits determine when it stops.
An automatic bound reuses only calibrations produced with `max_writes: auto`,
which check that the count-only and traced passes agree.
On mapped nRF52, STM32F4 and STM32H7 platforms, traced CPU stores outside
programming windows have `kind: store` entries. Replay applies these entries
in order, including before the first program. They have no cut index and
contribute neither to the calibrated program count nor to plan bounds.
The trace comparison baseline includes them. Raw CFI bulk writes made by a
CPU use the same entries; normal CFI commands outside program mode do not
change flash. The optional STM32F4 interceptor refuses traced CPU stores
outside PG and reports their address and PC; use mapped flash for firmware
that makes such stores. Traced mapped stores wider than eight bytes are
refused with address and PC when they cannot be represented completely. Restoring the
boot image's original value inside a write-enable window counts as a program
when a preceding store changed that word, including a store outside the window.
The STM32H7 register controller observes CPU stores while a bank has PG set,
operation timing is enabled, a read observation is pending, or write tracing
is enabled. As a model limitation, a store to a bank with PG clear sets
PGSERR only when the controller observes it for a reason other than tracing
and timing is off. Tracing alone records the persistent store without
changing the controller status or interrupt output.
The fast STM32H7 controller also observes stores from the first bank unlock
until both banks are locked again, so count-only programs remain observable
across programming windows. A read-only boot with both banks locked, tracing
and timing disabled, and no pending read observation runs without this hook.
On fast STM32H7 platforms, each changed aligned word in a programming window
counts separately in calibration and live execution. Count-only CPU programs
reuse a flash baseline and read the aligned range touched by the window.
Monitor-driven windows use a full diff.
CFI flash counts each four-byte program, including repeated values. Its
trace indices start at one; zero-based cut `N` interrupts trace write `N + 1`.

The report's `summary.runtime_sweep.point_counts.calibration.program` and
`.erase` entries include `cut_ranges` and `not_cut_ranges`. Each pair
`[start, end]` denotes a half-open range of zero-based cut indices: `start`
is included and `end` is excluded. `cut_ranges` records first cuts that fired;
`not_cut_ranges` covers every other calibrated index, including indices
represented by sampling, capped out of the plan, or requested without firing.
Quick and heuristic sampling do not imply that every represented index was cut.
Coverage uses the measured calibration total even when the trace contains
fewer records than the program counter.

When `max_step_limit` is omitted, Tardigrade derives it at runtime from
`run_duration` and the emulated CPU's `PerformanceInMips`, with two-times
headroom and enough room for the runner's four-second control floor. An
explicit value remains authoritative. If an explicit ceiling stops
calibration or a clean control, the error names `fault_sweep.max_step_limit`
and reports its value.

To keep calibration bounded to the persistence operation of interest, add an
address boundary, a success-observation boundary, or both:

```yaml
fault_sweep:
  evaluation_mode: execute
  max_writes: auto
  calibration_stop:
    address: 0x08002000
    success_criteria: true
```

`address` stops when that halfword-aligned CPU address is reached. Use `symbol`
instead of `address` to resolve the boundary from the configured symbol source
at profile load. Symbol values have their Thumb bit cleared; missing or
duplicated definitions are refused. Reports preserve both the symbol and
resolved address.
`success_criteria: true` stops when the configured success checks are first
observed at the runtime polling boundary. The completed operation that caused
the observation remains in the count and trace, and the calibration result
records the stop reason, counts, final hash, and exact matched image. This is
execute-mode only. Omitting `calibration_stop` preserves the existing terminal
condition.

When `success_criteria.terminal_after_reset: true` is also configured, the
calibration success stop inherits that reset gate and the same post-reset
polling behavior for `memory_checks`: pre-reset success evidence cannot
truncate calibration, unmet post-reset `memory_checks` continue polling across
slices until all checks hold (stopping with `calibration_stop_success_criteria`),
and `calibration.stop.reset_observation` records the reset and check timing. An
address stop configured beside it can still close the operation at the exact
pre-reset boundary. Reports expose `calibration.stop.success_before_address`
when an ungated success stop wins before its configured address, because that
count may cover only a prefix of the operation.

OTP-only campaigns can declare an independent operation bound:

<!-- docs-test: context=otp_platform -->
```yaml
fault_sweep:
  max_writes: 100
  max_otp_blows: 5
  fault_types: [otp_blow_nop]
```

`max_otp_blows` is required when the intended OTP operation count cannot be
learned from calibration. It prevents a fixed-write campaign from silently
planning zero OTP points.

### Unknown keys and strict profile validation

Profile loading rejects unknown keys by default and suggests the closest known
key when a field is misspelled (for example,
`profile: unknown field(s): sucess_criteria; did you mean 'success_criteria'?`).
Unknown fields are refused because their values have no effect. The refusal
includes a close-match suggestion when one is available.

Before starting Renode, `audit_bootloader.py` also validates that declared
input files (`platform`, `bootloader.elf`, `images.*`, `setup_script`, etc.)
exist (listing every candidate path checked), that `flash_backend` names a
supported fault-injection peripheral on the platform `.repl`, that declared
slots lie within the platform's memory regions, that `success_criteria` slot
names exist in `memory.slots`, and that configured `fault_types` have the
required platform peripherals (`OTPMemory`, `I2CFaultProxy`,
`GenericNvmController`, or an erase-capable flash backend).

Use `tardigrade check --profile path/to/profile.yaml --strict-profile` (with
repeatable `--profile` and optional `--repo-root`) to run the full loader and
pre-Renode input, `.repl`, slot, and mode checks without launching Renode or
writing any files. Use `audit_bootloader.py --strict-profile` or set
`strict_validation: true` in the YAML for CI-facing profiles. In addition to
rejecting unknown fields, strict validation requires at least one observable
success criterion and requires platform, firmware, image, setup, probe,
provider, hook, component, and phase asset paths to be relative and remain
beneath the selected repository root.

Every profile refuses conditional `fault_sweep` configuration blocks
(`read_fault_config`, `instruction_skip_config`, `i2c_fault_config`,
`rc_injection_config`, `timed_bit_corruption_config`, `nvs_corruption`,
`fault_distribution`) and `max_heuristic_points` when their enabling fault
type or `sweep_strategy` is not configured. `instruction_skip` requires
`instruction_skip_config`; `verification_probes` requires `instruction_skip`.
`boot_cycle_hook` requires `boot_cycles >= 2`. Memory-check names in
`known_findings` require the memory-check matching keys, such as
`exactly_failed_memory_checks`, instead of `exactly_failed_checks`.

For `base_profile`, strict validation rejects empty or absolute paths and checks that the resolved target stays within the active directory boundary. `load_profile` accepts an optional `strict_root` boundary and defaults to the directory containing the child profile when `strict_root` is `None`. Relative `base_profile` paths may use `..` segments when the resolved target remains inside that boundary. `audit_bootloader.py` passes `--repo-root` as `strict_root` only when `--repo-root` is given on the command line, which allows a profile in a subdirectory to inherit from a base profile higher in the same repository tree.

### Fault types

Profile loading resolves the selected `flash_backend` from the platform's
peripheral declarations and local `using` includes, including memory aliases
and separate NVM controllers. A missing platform or selected storage reference
is refused. An include supplied by the emulator can remain unresolved when
all selected backend, controller, OTP and I2C peripherals are declared in the
resolved description. File names do not establish fault support.

A storage type supplied by `extra_peripherals` can use `power_loss`,
`swap_progress`, `security_state_erase` and `interrupted_erase`. Other native
write, erase and read effects are refused because the tool cannot establish
that the supplied type implements them. Bundled types use the capability
table. `mram_torn_word` retains its runtime property checks.

Every selected fault must have its requested effect on that model. Mixed
fault lists containing an unsupported type are refused, including recovery
cuts, hook and confirm faults, metadata faults, typed points, multi-fault
sequences and faulted update phases. Inherited selections and command-line
evaluation overrides receive the same checks. `--robot-var` cannot replace
`PLATFORM_REPL`, `FLASH_BACKEND`, `NVM_CONTROLLER`, `OTP_PERIPHERAL`,
`I2C_FAULT_PERIPHERAL`, `FAULT_TYPE_CSV`, `EVALUATION_MODE`, `FLASH_TIMING`,
`MACHINE_PROPERTIES_B64`, `BOOT_CYCLES` or `BOOT_CYCLE_HOOK`: these bypass
profile selections that establish fault and option support.
`SWEEP_DIFF_LOOKAHEAD`, `NO_BOOT_MIN_EMULATED_S`, `NO_BOOT_ZERO_WRITE_SLICES`,
`BACKEND_BUS_BASE` and `BACKEND_BUS_SIZE` remain usable. The bus variables
supply address/size metadata for the selected backend; they do not select a
different peripheral or change its bus registration. Select them in the profile. An explicitly listed
`i2c_fault_config.fault_types` must be nonempty and match the I2C types in
`fault_sweep.fault_types`; the latter list schedules the transactions.

NVMemory supports power-loss, bit-corruption and driver-error writes. The
mapped and custom MRAM trackers also support write rejection and return-code
injection. CFI flash supports power-loss writes and interrupted erase, but
refuses the other write effects and multi-sector atomicity. The STM32F4
controller refuses wear-leveling corruption; its direct-write interceptor
also refuses silent write failure and write disturb with operation timing off.
With typical or maximum operation timing, those writes use the controller's
timed program path and support both effects. EEPROM page writes do
not provide erase faults. NVMemory refuses multi-sector atomicity and requires
a wired erase controller or explicit erase fault points for interrupted erase.

Read faults and timed bit corruption require read interception and a supported
read-fault runner path. Mapped flash and MRAM tracker read-fault properties do
not intercept reads. Serial flash and EEPROM read mutations exist at the bus
level, but their fast runner path cannot arm `read_bit_flip`. Timed bit
corruption can arm their bus read mutations. NVMemory aliases do not forward
write-fault or read-fault arming. Selecting
an alias, including through a controller, is refused for those faults. Select
the target memory to arm them.
`command_drop` requires `nvm_controller` selecting a command-based controller;
hook and confirm command drops act on the hook bus and do not require that
controller. Hook and confirm faults require a Python `boot_cycle_hook` and a
direct-memory or fast backend; separate NVM controller backends are refused.
Metadata preloads support power loss and bit corruption; `command_drop` is
refused because the preload would stop as a power loss instead. Explicit
`points` cannot encode `instruction_skip`, `timed_bit_corruption` or
`nvs_corruption`: these require address or variant payloads generated from
their campaign configuration. Explicit multi-fault sequence stages accept
only the fault types their stage runner can arm; other types are refused. OTP faults require `otp_peripheral`
selecting OTP memory. A peripheral elsewhere on the platform does not satisfy
an omitted or incorrect selection.

```yaml
fault_sweep:
  fault_types: [power_loss, bit_corruption, interrupted_erase]
```

`fault_sweep.fault_types` defaults to `[power_loss]`. The table lists the
injectable faults and the semantic selector `security_state_erase`.
The host and Renode use the same fault names, wire codes and operation kinds.

| Fault type                 | What it does                                   | Backend requirement  |
| -------------------------- | ---------------------------------------------- | -------------------- |
| `power_loss`               | Truncate write at fault point                  | All                  |
| `swap_progress`            | Cut power at swap-iteration boundary           | All                  |
| `bit_corruption`           | NOR-physics bit flips (1-to-0)                 | All                  |
| `interrupted_erase`        | Partial page erase                             | NVMC, NVMemory       |
| `command_drop`             | Silently dropped NVM controller command        | GenericNvmController |
| `security_state_erase`     | Power-loss cuts around security/shared erase units | Calibration trace or declared geometry |
| `silent_write_failure`     | Write accepted but data not stored             | All                  |
| `driver_error`             | Write rejected and error status raised         | Instrumented driver/backend |
| `rc_injection`             | Write rejected and return code forced non-zero | Arm execute          |
| `write_disturb`            | Adjacent cell corruption                       | All                  |
| `write_rejection`          | Write dropped with no driver-visible error     | All                  |
| `multi_sector_atomicity`   | Cross-page partial erase                       | Erase-capable flash  |
| `wear_leveling_corruption` | Wear-leveling metadata corruption              | All                  |
| `reset_at_time`            | CPU reset at a time offset                     | All                  |
| `read_bit_flip`            | Transient read corruption                      | NVMemory, MRAM       |
| `timed_bit_corruption`     | TOCTOU: bit flip armed at specific code point  | NVMemory, MRAM       |
| `instruction_skip`         | Voltage-glitch instruction skip (NOP)          | Arm execute mode     |
| `nvs_corruption`           | NVS/config region corruption                   | Declared `nvs_region` |
| `i2c_nack`                 | I2C NACK on secure element transaction         | I2CFaultProxy        |
| `i2c_timeout`              | I2C bus timeout                                | I2CFaultProxy        |
| `i2c_bit_flip`             | I2C data bit flip in transit                   | I2CFaultProxy        |
| `i2c_truncated`            | Truncated I2C transaction                      | I2CFaultProxy        |
| `i2c_wrong_address`        | I2C response from wrong address                | I2CFaultProxy        |
| `otp_partial_program`      | Partial OTP fuse blow                          | OTPMemory            |
| `otp_stuck_bit`            | OTP bit stuck at 0 or 1                        | OTPMemory            |
| `otp_read_disturb`         | OTP read returns wrong value                   | OTPMemory            |
| `otp_overblow`             | OTP fuse blown past threshold                  | OTPMemory            |
| `otp_blow_nop`             | OTP blow executes but fuse unchanged           | OTPMemory            |

### Swap progress (semantic cutpoints)

`swap_progress` is the first semantic fault selector beyond raw write indices. Instead of "cut power at write N", it means "let the bootloader make real swap progress, interrupt it at the next slot-sector boundary, then reboot and observe resume behavior."

### Security-state erase domains

Before Renode starts, Tardigrade normalizes every declared durable byte owner
into checked half-open intervals. This includes the bootloader, executable and
staging slots, postmortem partitions, metadata, NVS/configuration storage, and
named persistent fields. Adjacent owners are valid; overlapping peers are not.
Containment must be explicit, while two disjoint fields may intentionally share
one physical erase unit.

Set `ownership_manifest_complete: true` only when the profile declares every
durable allocation for the device. Complete manifests fail closed on missing
durable-memory bounds, a missing bootloader region, overflow, out-of-bounds
owners, unknown parents, or byte conflicts. Without the assertion, the same
declared-region checks still run, but reports say `not_assessed` for whole-device
layout safety instead of implying a clean result.

Minimal vendor-neutral example:

<!-- docs-test: platform=platforms/stm32f4_fast.repl -->
```yaml
ownership_manifest_complete: true

bootloader_region: {base: 0x08000000, size: 0x8000}

memory:
  erase_regions:
    - {base: 0x08000000, size: 0x80000, sector_size: 0x1000}
  slots:
    exec: {base: 0x08008000, size: 0x20000}
    staging: {base: 0x08028000, size: 0x20000}
  postmortem_partitions:
    - {name: scratch, base: 0x08048000, size: 0x8000}
    - {name: config_partition, base: 0x08050000, size: 0x2000}

metadata_fault_regions:
  # The relative form explicitly makes this a child of slot:staging.
  - {name: trailer, slot: staging, offset: 0x1F000, size: 0x1000}

nvs_region: {address: 0x08050000, size: 0x2000,
             parent: partition:config_partition}

persistent_state_layout:
  erase_regions:
    - {start: 0x08050000, end: 0x08052000, erase_size: 0x1000}
  fields:
    - {name: rollback, base: 0x08050000, size: 8,
       role: security_monotonic, parent: nvs}
    - {name: config, base: 0x08050100, size: 0x80,
       role: mutable, parent: nvs}
```

Absolute metadata regions and persistent fields use canonical parent IDs when
they are contained by another owner: `bootloader`, `slot:<name>`,
`partition:<name>`, `metadata:<name>`, `nvs`, or `persistent:<name>`. Relative
metadata declarations infer `slot:<name>` automatically. Physical erase-region
declarations describe geometry and bounds, not byte ownership, so sharing an
erase unit does not by itself create an ownership conflict.
Postmortem partitions and `nvs_region` accept the same `parent` field; nested
partitions use `parent: partition:<name>`.

The normalized plan is emitted as `ownership_layout` in profile and campaign
JSON. Its `write_ranges` are also the ranges consumed by `no_oob_writes`, so
preflight and runtime checks use one source of truth.

Persistent records can be logically separate while sharing one physical flash
erase unit. Declare that coupling when it matters:

```yaml
persistent_state_layout:
  erase_regions:
    - {start: 0x08010000, end: 0x08020000, erase_size: 0x2000}
  fields:
    - {name: policy_epoch, base: 0x08012000, size: 8, role: security_monotonic}
    - {name: display_preference, base: 0x08012020, size: 4, role: mutable}

fault_sweep:
  fault_types: [security_state_erase]
```

The offline profile report maps every field to its physical half-open erase
unit and emits `SECURITY_STATE_SHARED_ERASE_UNIT` when a security field shares
one with a mutable or recovery field. This is a candidate risk, not proof of a
security failure. The semantic selector prefers calibration erase boundaries;
when no erase events are available it maps the write trace using the declared
geometry. It cuts power at the erase boundary, the first write afterward, and
the final restoration write for each security field. A trace/geometry mismatch
is an infrastructure error and is never silently resolved.

To print this report without running Renode, use:

```bash
python3 scripts/security_state_layout.py profiles/my_profile.yaml
```

```yaml
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  fault_types: [swap_progress]
  max_writes: auto
```

This is aimed at resume-path bugs: off-by-one sector indexing, wrong-slot resume, stale trailer cleanup, rollback loops, and similar state-machine failures that only appear on the boot after interruption.

Implementation details:

- Calibration must run, because `swap_progress` is derived from the clean write/erase trace.
- Tardigrade prefers calibration erase data to detect real sector boundaries.
- If no erase trace is available, tardigrade uses declared or modeled erase regions, with `memory.page_size` buckets outside those regions.
- On non-uniform flash such as STM32F4, the erase trace is the important source of truth; `page_size` fallback is only approximate.
- A clean result also requires coverage. If calibration only touches slot trailers/metadata, only touches flash outside the declared slots, or performs no NVM activity at all, tardigrade fails the run instead of reporting a clean `PASS`.

### Instruction skip (voltage glitch)

The `instruction_skip` fault type models a voltage-glitch attack that causes the CPU to skip one or more instructions. Each fault point is an instruction address rather than an NVM write index. The harness replaces the target instruction with Thumb NOPs (`0xBF00`), boots the firmware, and checks whether the system still recovers.

For instruction\_skip testing, the tool automatically suppresses sysbus warnings from wild-pointer dereferences caused by NOP'd instructions. NOP'd crypto or big-number code often corrupts pointer registers, causing reads/writes to unmapped addresses. These are expected denial-of-service outcomes (HardFault on real silicon) and do not require platform REPL changes. `sweep_hash_bypass_symbols` is also automatically disabled when `instruction_skip` is in `fault_types`, since hash bypass patches break image validation and make instruction-skip findings meaningless.

Instruction-skip execute-mode sweeps retain the configured emulated-time
`progress_stall_timeout_s` (`20` seconds when omitted, `0` to disable). Choose
it above the longest silent computation of a correct boot. A positive stall
period must be strictly shorter than `max_step_limit / (PerformanceInMips *
1000000)`. An instruction ceiling that cannot reach the stall period
is refused at profile load when the CPU rate is declared in the platform or
`machine_properties`; platform defaults and setup-script rates are checked
on the CPU before the first instruction-skip point. The refusal names both
budgets and the CPU rate. A point that continues making progress at an
instruction, emulation or wall limit remains an incomplete `timeout`.

An instruction-limit timeout names `fault_sweep.max_step_limit` in the verdict
warning, with any observed storage activity in the final execution slice.
Repeated erases of erased pages count as progress even when the persistent
bytes do not change. Finite erase loops and timed flash operations can exhibit
that behaviour. Neither a repeated operation sequence nor an unchanged flash
snapshot proves a nonterminating boot. Increasing an execution limit gives
more observation time without establishing that a repeating boot will finish.

The instruction-skip Phase-1 wall allowance covers `max_step_limit` instructions
at the clean control boot's measured instructions per host second, with
four-times headroom. The campaign's control measurement is reused by its batches and workers;
a session without a campaign measurement runs a clean control before its first
instruction-skip point. The automatic allowance is the larger
of that estimate and `10 * run_duration`, bounded to 10–600 host seconds.
`phase1_wall_timeout_s` sets a minimum and can exceed the automatic ceiling.
The runner refuses a wall allowance that cannot cover the stall period plus
one Phase-1 slice at the measured control rate. Slice counts include the stall
period and startup headroom, including when the stall timeout is omitted.

A clean control stopped by its own stall rule is a profile budget error. Raise
`progress_stall_timeout_s` above that control's reported longest silent interval,
then choose `max_step_limit` to cover the stall period with instruction headroom.
An omitted instruction ceiling uses the same CPU-rate and runtime derivation at
profile load and in the emulator. Declared CPU rates permit rejection before
calibration even when both budgets are omitted.

The campaign's clean control supplies its measured rate to standalone batches,
additional workers and retries. These runs reuse that measurement without an
additional boot. Rate variation during a faulted boot can extend its allowance
within the automatic ceiling. Without a campaign measurement, a new session
measures one clean boot locally and reuses it within that session.

A failed skipped boot is followed by original-code recovery using
`phase2_wall_timeout_s` and `phase2_time_slice`. The outer batch and single-point
runner guards reserve the faulted boot's maximum wall allowance, the requested
recovery boots (at least one), one clean measurement boot per new session and
startup overhead. The measurement reservation covers the Phase-2 wall floor
used by clean controls with flash timing. Explicit point and campaign deadlines
retain their limits.
A missing control rate adds one clean Phase-1 boot, without declared follow-up
cycles, before patching the instruction. Its baseline is discarded before the
faulted boot, and its elapsed time is excluded from the point budget and counters.
`signals.instruction_skip_budget` records the budgets and control measurement.

Faulted instruction-skip boots measure their own instruction rate after returning
slices. A slower rate extends an unexpired wall allowance within the same
600-second automatic ceiling and any larger configured floor. This covers copy
and clear loops that run beyond mapped memory, where bus accesses execute much
slower than direct memory accesses. Bus read values, write effects and tagged
accesses retain their platform semantics. Instruction limits, emulation limits,
point budgets and expired wall deadlines produce incomplete `timeout` outcomes.

Every `emulation RunFor` slice—including post-VTOR settling slices—is clamped to the remaining wall budget, and any expired wall deadline or instruction-step limit ends immediately as an incomplete `timeout` observation rather than running extra slices or misclassifying a truncated boot as `hard_fault`. Instruction-skip runs do not stop early on `b .` or `wfi` loops: points run to the emulated stall period so delayed interrupts, resets, or long computations inside the profile's period are observed, and `no_boot_stall` halts inside an application slot evaluate full slot and content criteria from the current PC rather than historic PC samples.

`driver_error` is a non-halting write fault. The target write does not land, and the backend reports the error. How the error reaches firmware depends on the backend. On `NRF52NVMC` and `STM32F4FastFlash`, `DriverErrorRequiresReturnHook` is true, because the Zephyr drivers on those parts never see the peripheral flag in time (the nRF52 driver polls only READY; the STM32F4 driver polls `FLASH_SR` before write tracking fires). There the sweep reuses the `rc_injection` return hook and forces the configured return value from the wrapper whose write was dropped, recording `driver_error_model: software_return_code` and `rc_injection_model: software_return_code`. On other backends the error stays a peripheral status flag (`driver_error_model: peripheral_status_flag`) that software may or may not read.

A `driver_error` point that reached firmware as a software return code is classified exactly like an `rc_injection` point: the finding validator dismisses a fail-closed availability outcome as `dos_only` (`rc_injection_fail_closed`) under `rc_injection_config.severity_model: security`, and retains it as a finding under `availability`. This applies only when the hook applied the value (`rc_injection_applied: true`). A status-flag `driver_error`, or a return-hook point where the hook did not apply, keeps the ordinary write-fault classification.

`rc_injection` is a non-halting execute fault. It reuses the write-rejection data path so the target write does not land, then forces a configured wrapper's return register when control returns to that wrapper. The target function is selected by ELF symbol, so the same profile mechanism can exercise storage, security-state, or bootloader wrappers:

```yaml
fault_sweep:
  fault_types: [rc_injection]
  rc_injection_config:
    symbols: [storage_write]
    return_value: -5          # signed or unsigned 32-bit integer
    return_register: 0        # Arm r0 by default
    require_applied: true     # missing entry/return hook is infrastructure failure
    severity_model: security  # fail-closed denial of service is not a security finding
```

The defaults preserve existing profiles: `symbols: [flash_area_write]`, `return_value: -5`, `return_register: 0`, `require_applied: true`, and `severity_model: security`. `symbols` must be non-empty and contain unique ELF names. Nested calls are tracked independently, and the result contains configured symbols, resolved addresses, entered-call count, and the symbol/address where the return value was applied. An explicit symbol that cannot be resolved fails closed; it is never replaced with the default symbol.

`severity_model` follows the same policy split as instruction-skip testing, and also governs `driver_error` points delivered through the return hook. Under `security`, a handled return error that fails closed without booting untrusted firmware is recorded as denial-of-service evidence but is not a security finding. Use `availability` when fail-stop behavior is itself in scope; integrity outcomes such as booting the wrong image remain findings under either model.

### Terminal-error escape campaigns

Use `terminal_error_paths` to derive instruction-skip points from the emitted
bootloader ELF. Direct `BL` calls and direct tail branches to a declared fatal
handler are recorded with their bytes and disassembly. The runtime control must
reach the callsite and remain terminal; the paired skip run observes the same
restored inputs and reports `TERMINAL_ERROR_PATH_ESCAPED` only after the skip
was applied and a forbidden sink was reached.

```yaml
terminal_error_paths:
  - name: rejected_request_must_remain_terminal
    handler_symbols: [reject_request]
    containing_symbols: [process_candidate]
    forbidden_sink_symbols: [commit_state]
    expected_control: terminal
    required_failure_marker:
      address: 0x20001000
      expected_value: 0x45525221
      mask: 0xffffffff
      op: eq
```

`required_failure_marker` uses the existing `success_criteria.memory_checks`
operators (`eq`, `ne`, `ge`, `le`, and `nonzero`). An indirect call that cannot
be resolved, an ambiguous symbol range, or a missing symbol is retained as an
unresolved or infrastructure result; it is never treated as passing.

Terminal-error campaigns derive and run their own execute-mode instruction-skip
points and do not require `fault_types: [instruction_skip]` or an
`instruction_skip_config`. They always skip exactly one emitted instruction.

Configure a separate ordinary instruction-skip campaign inside `fault_sweep`
when broader CPU-fault coverage is also desired:

```yaml
fault_sweep:
  fault_types: [power_loss, instruction_skip]
  instruction_skip_config:
    target_addresses:
      - { symbol: Reset }
      - { start: 0x00000100, end: 0x00000400 }
      - { start: 0x00001000, end: 0x00001200 }
    skip_count: 1
    severity_model: security
```

Each `target_addresses` entry may be either an explicit `{ start, end }` range or a `{ symbol }` query. `symbol` specs support two matching modes: plain strings use substring matching (`{ symbol: Validate }` matches every function whose name contains `Validate`), while fnmatch glob patterns use case-sensitive glob matching (`{ symbol: "bootutil_img_validate*" }` matches `bootutil_img_validate` and `bootutil_img_validate_encrypted_uniflash` but not `do_bootutil_img_validate`). A string is treated as a glob if it contains `*`, `?`, or `[`. Mixed lists are supported.

When a symbol matches multiple functions, tardigrade includes every matching range and logs the resolved addresses at profile-load time. If a query matches nothing, profile loading fails with a clear error that lists the available function symbols. For `STT_FUNC` entries with `st_size: 0`, tardigrade infers the end address from the next function symbol.

`target_addresses` ultimately resolves to address ranges to scan. Tardigrade walks those ranges as Thumb instructions, not raw halfwords: second halfwords of 32-bit Thumb instructions are skipped automatically and never become standalone fault points. `start` must be halfword-aligned. `skip_count` controls how many consecutive instructions to NOP (default 1). A single skipped 32-bit instruction automatically patches both halfwords to `0xBF00`.

Instruction-skip fault points are always run in execute mode (full CPU boot) -- trace replay is not applicable since the fault is CPU-level, not NVM-level.

To find good target ranges, disassemble your bootloader ELF and identify critical code paths: hash validation, signature checks, version comparisons, or metadata parsing. Narrow ranges produce faster sweeps; whole-function ranges give broader coverage.

`severity_model` controls whether crash-only instruction skips are treated as informational noise or as findings:

- `security` (default): only `security_bypass` outcomes count as findings. Crash-only results are reported as `dos_crash` / `dos_recovery` advisories and do not fail the verdict.
- `availability`: crash-only instruction skips remain findings. Use this for safety-critical systems where denial of service is itself unacceptable.

```yaml
fault_sweep:
  fault_types: [instruction_skip]
  instruction_skip_config:
    target_addresses:
      - { symbol: bootutil_img_validate }
    severity_model: availability
```

With the default `security` model, a hardened bootloader can produce a verdict like:

```text
PASS — 0 security bypass points (253 DoS crash points, expected for glitch model)
```

Only true bypasses such as `wrong_image`, `rollback_accepted`, or equivalent verification escapes fail the sweep.

#### Verification probes

See [MCUboot instruction-skip results](mcuboot-instruction-skip-results.md) for
local campaign reports from the shipped MCUboot profiles, including probe
classification counts and incomplete runs.

`verification_probes` add deterministic layer-by-layer return-value capture to instruction-skip sweeps. This is useful when a skipped instruction might breach one verification function but a later function still catches the tampered image.

```yaml
fault_sweep:
  fault_types: [instruction_skip]
  instruction_skip_config:
    target_addresses:
      - { symbol: bootutil_img_validate }
  verification_probes:
    - symbol: bootutil_img_validate
      return_register: r0
      success_value: 0
      label: hash_validation
    - symbol: "boot_validate_slot.isra.3"
      return_register: r0
      success_value: 0
      label: slot_validation
```

For compatibility with older prompts and notes, tardigrade also accepts the legacy wrapper form:

```yaml
fault_sweep:
  fault_types: [instruction_skip]
  instruction_skip_config:
    target_addresses:
      - { symbol: bootutil_img_validate }
  verification_bypass_probe:
    enabled: true
    probe_functions:
      - symbol: bootutil_img_validate
        expected_success_value: 0
        layer: hash_validation
```

`verification_bypass_probe.probe_functions[*].layer` maps to the probe label, and `expected_success_value` maps to `success_value`. Use either `verification_probes` or `verification_bypass_probe`, not both.

Each probe attaches to the function symbol, records the return register on the first completed call, and emits structured telemetry in the result JSON:

- `verification_probes`
- `verification_probe_classification`
- `verification_defense_in_depth`
- `verification_bypass_labels`
- `verification_bypass_detected`
- `verification_full_bypass`

This lets tardigrade distinguish:

- CPU crash before verification
- first layer held
- first layer breached but later layer caught it
- full end-to-end bypass

#### Function-return effect contracts

Use `function_return_probes` to capture a function's return value in every
execute-mode campaign, including control runs and non-instruction faults. The
same entry/return hook and telemetry path is used as `verification_probes`.
`capture` may be `first`, `last`, or `all`; `all` retains every raw 32-bit
return value and requires an explicit contract call selector.

Profiles and command-line evaluation-mode overrides refuse these probes with
state evaluation, which does not execute the probed functions.

```yaml
fault_sweep:
  evaluation_mode: execute
  function_return_probes:
    - label: persist_generation
      symbol: commit_generation
      return_register: 0
      capture: last

invariants: [success_implies_effect]
invariant_config:
  success_implies_effect:
    - name: generation_is_persisted
      probe: persist_generation
      success_values: [0]
      call: last
      evaluate_control: true
      require:
        all:
          - {source: post, path: state.commit_generation, op: ge, value: 6}
          - {source: post, path: state.commit_generation, op: gt_pre}
```

The condition operators are `eq`, `ne`, `lt`, `le`, `gt`, `ge`, their
`*_pre` comparison forms, `changed`, and `unchanged`. Conditions read the
semantic pre-state and post-state dictionaries; `any` requires one child and
`all` requires every child. A successful configured return with a missing
effect is reported as `SUCCESS_WITHOUT_REQUIRED_EFFECT`. Missing telemetry,
state, paths, or selected calls fail closed as evaluation errors. A non-success
return does not violate the contract.

### Sweep strategy

Default is `heuristic` — classifies writes by address and samples densely near trailer/metadata regions, sparsely over bulk data when the backend supplies an address-bearing calibration write trace. If `sweep_strategy` is omitted and no address-bearing trace is available, Tardigrade prints a note to stderr and falls back to an every-write sweep (explicitly setting `sweep_strategy: heuristic` refuses instead unless bounded by `--quick`, `--fault-start`/`--fault-end`, `--fault-step`, or `--max-cuts`). Override with `sweep_strategy: exhaustive` for full coverage (slower), or `sweep_strategy: distinct_states` to compute the canonical persistent state left by each candidate first cut from the calibration trace and plan one point per distinct state.

```yaml
fault_sweep:
  evaluation_mode: execute
  sweep_strategy: distinct_states
  max_distinct_states: 250   # optional phase-spread cap
```

`distinct_states` reuses the chunked Merkle-tree persistent-state model and SHA-256 identity from `scripts/recovery_state.py`. From the initial NVM baseline (or the deferred `tracking_start_address` boundary snapshot on MRAM), it steps the merged calibration write and erase stream in device execution order:

1. **Candidate first cuts**: evaluates cutting before every write (when `power_loss` or `swap_progress` is configured) and before every erase when erase fault points are enabled (`include_erase_fault_points: true` or `interrupted_erase`). Even when erase fault points are disabled, completed erases in the calibration trace update the running persistent prefix so post-erase writes see the exact erased sector contents.
2. **Torn outcomes and ECC marks**: applies the configured interrupted-operation outcome (`torn_word` on flash/CFI backends; `mram_torn_word` on MRAM/NVMemory backends, including `half`, `untouched`, `programmed`, `corrupted`, `uncorrectable` word marks, and deterministic per-point weighted choice draws via `torn_word_seed` / `mram_torn_word_seed`).
3. **Representative selection and duplicate grouping**: keeps the earliest cut in trace sequence order that leaves a given persistent state identity as the planned representative and records every later write or erase cut that leaves the identical state under `duplicate_cuts` (both in the top-level `first_cut_states` report block and on each representative's `first_cut_state` result annotation).
4. **Optional phase-spread cap (`max_distinct_states`)**: when the number of distinct first-cut states exceeds `max_distinct_states`, the trace is segmented into contiguous region phases (`<slot>_data`, `<slot>_trailer`, `scratch`/declared partitions, `metadata:<name>`, `bootloader`, `nvs`, or `outside`). When `max_distinct_states` is at least the number of active phases, progressive water-filling tests phases whose distinct-state count fits their fair share in full while long phases share the remaining quota and sample evenly spaced distinct states across each long phase. When active phases outnumber `max_distinct_states`, evenly spaced active phases get quota `1` and the remaining phases get quota `0` (so short phases are not guaranteed to be covered when phases outnumber the cap). Check `first_cut_states.phases[].tested_in_full`, `first_cut_states.phases[].selected_states`, and `first_cut_states.phases[].omitted_representatives` to see which phases were tested in full, sampled, or omitted.
5. **Load-time and planning refusals**: `distinct_states` requires `mode: runtime`, `evaluation_mode: execute`, `durability_model: direct`, halting first-cut fault types (`power_loss`, `interrupted_erase`, `swap_progress`), no separate `nvm_controller` or `otp_peripheral`, and a direct width-explicit trace-capable flash or MRAM backend (and `TrackingBaseSnapshot` on MRAM when `tracking_start_address` is nonzero). Profiles that violate any requirement are refused at load time naming the missing capability; missing or width-ambiguous calibration traces fail closed during planning without falling back to `exhaustive`.
6. **Combination with `state_search` and `phase2_fault`**:
   - When `sweep_strategy: distinct_states` is combined with `phase2_fault.state_search.enabled: true` (or when `state_search.first_cuts.mode: distinct_states` is set explicitly), generation-1 first cuts come from the same distinct first-cut representative set (including `max_distinct_states` phase-spread capping when configured, and restricted to `first_cuts.ranges` when `mode: ranges` is explicitly set).
   - With `phase2_fault` in representative grid mode (no `pairs`, `chains`, or `state_search`), the Phase-1 representative pool is drawn from the selected distinct-state write and erase representatives.
   - With `phase2_fault.pairs` or `phase2_fault.chains`, the configured first cuts are the candidate universe. Each pair or chain's first cut is mapped to its canonical first-cut persistent state and earliest representative cut, deduplicating pairs or chains that share the same first-cut state identity and remaining recovery cut(s). A cap applies only to those configured first-cut states.
7. **Canonical point accounting**: `point_counts.first_cut_states` (and all text, Markdown, HTML, and zero-day summary renderers) reports `candidate_cuts`, `distinct_states`, `planned_states`, `tested_states`, `duplicate_cuts`, `capped_states`, and `"N of M distinct first-cut states tested"` for both `program` and `erase` domains and in total.

An explicitly configured heuristic strategy requires an address-bearing write
trace. Trace-capable fast backends perform a fine calibration rerun when the
coarse pass stops at VTOR, while direct NVMemory backends record their first
pass. A controller-only `nvm_ctrl` backend cannot provide this trace; select
its direct NVMemory peripheral when available, or use an exhaustive sweep
bounded with `--fault-step`.

The [MRAM trace planning example](../examples/heuristic_mram_trace/README.md)
uses the direct trace for heuristic selection even with `--quick`. Its
controller-only profile uses a bounded exhaustive sweep and both profiles
declare the synthetic handoff's expected control outcome.

Calibration coverage can also consume the direct NVMemory backend's exact MRAM
program trace. Each event carries an absolute address and program width, so a
program crossing slot-data, trailer, declared-metadata, or outside-slot
boundaries contributes to every region it touches. When a legacy write trace
is present, it remains authoritative for coverage and the exact trace is
validated against it; the two representations are never added together, and
contradictory provenance fails closed. With no legacy write trace, the exact
program trace is authoritative for coverage. Exact program events are not
converted into replay input or heuristic fault points.

### Hash bypass

If your bootloader validates image hashes (SHA-256, CRC), the Phase 2 recovery boot spends most of its time in crypto. Bypass it for speed:

```yaml
fault_sweep:
  sweep_hash_bypass_symbols: ["bootutil_img_validate"]
```

Symbol names support fnmatch glob patterns (e.g., `bootutil_img_validate*`). Plain strings use substring matching as before. Patches the named function to return 0 immediately, but only for faulted sweep runs. Control boots, calibration, and `partial_staging` keep normal validation behavior. Add `--no-hash-bypass` on the CLI to disable the optimization entirely.

### Heuristic tuning

```yaml
fault_sweep:
  heuristic:
    tier2_step: 3 # sample every Nth write in boundary regions
    tier3_step: 100 # sample every Nth write in bulk data
    target_points: 500 # cap total points (overrides step calculations)
    critical_regions:
      - { start: 0x00081FE0, end: 0x00082000 } # always Tier 0
      - { symbol: boot_set_confirmed } # resolve from bootloader ELF
```

`critical_regions` promotes matching writes into Tier 0, alongside `memory.bootloader_region`. Use this when you already know that certain metadata writes are security-critical and should never be thinned by the heuristic. Each entry may be either:

- `{ start, end }` explicit bus-address range
- `{ symbol }` substring query resolved against bootloader ELF function symbols

Symbol resolution uses the same `STT_FUNC` substring matching as `instruction_skip_config`. Matching writes are counted in `critical_region_writes` and included in `tier0_count` in the heuristic summary.

### Reset mode

```yaml
fault_sweep:
  reset_mode: cold # default: warm
```

Both modes run `machine Reset` and clear the declared `volatile_regions` before the recovery boot. `cold` also saves and restores the NVM contents around the reset. Neither tears down or recreates peripherals. Use `retained_regions` for RAM preserved across warm resets (and `power_domain` with `vbat_present: true` for backup-domain retention across power loss).

The STM32H743 fast platform connects RCC to the NVIC. Firmware can clear reset
flags by writing `RMVF` in `RCC_RSR` at `0x580244d0`.

### Flash interrupted-operation outcomes

```yaml
fault_sweep:
  torn_word: # one name, or a weighted per-cut list
    - fixed
    - untouched
    - programmed
    - partial_bits: 3
  torn_word_seed: 7
```

`torn_word` is the backend-neutral setting for flash. It is supported by `NRF52NVMC`, `STM32F1FlashController`, `STM32F4FlashController`, `STM32F4FastFlash`, `STM32H7FlashController`, `STM32H7FastFlash`, `STM32L4FlashController`, `An521NvmInterceptor`, `CFIFlash`, the `NRF52NVMC` fast backend in `cortex_m4_flash_fast.repl`, flash trace replay, writeback reconstruction, and computed recovery-state reconstruction.

- `fixed`: preserve the backend's behavior from profiles that predate this setting. A cut program retains the pre-program bytes on every flash backend. A cut erase erases the first half and retains the second half on every listed backend except `CFIFlash`, where it retains the complete sector.
- `untouched`: retain all pre-operation bytes for either a cut program or a cut erase.
- `programmed`: commit the complete program value for a program cut. For an erase cut, complete the erase and fill the complete span with `EraseFill`.
- `partial_bits`: choose a deterministic non-empty, non-complete subset of the bits that differ between the old and target values when at least two bits differ. A one-bit operation necessarily reaches the target because there is no distinct intermediate value. Program cuts only move bits away from `EraseFill`; erase cuts only move bits toward `EraseFill`.
- `uncorrectable` (`STM32L4FlashController` / `platforms/stm32l476.repl` only; requires `evaluation_mode: execute` and is not supported with `durability_model: writeback`): models an interrupted 64-bit double-word program (or interrupted page erase) whose partially written 72-bit data+ECC codeword fails SECDED decoding on read. Backing storage retains the pre-operation bytes and the affected 8-byte double-word(s) are marked uncorrectable across reset. Any CPU read (including via the `0x00000000` alias) overlapping a marked double-word latches `FLASH_ECCR.ECCD = 1`, `BK_ECC`, and `ADDR_ECC[18:0]` (when neither `ECCC` nor `ECCD` is already set) and pends a Cortex-M NMI (taken after the load instruction completes). Because the physical flash cell is partially programmed, attempting a non-zero reprogram of a marked double-word without erasing its page fails with `FLASH_SR.PROGERR = 1` and keeps the uncorrectable mark; erasing the page or programming `0x00000000_00000000` clears the mark.

The partial-bit selection mixes `torn_word_seed`, the program or erase index, the program-unit offset, and an operation-domain tag. Live peripherals, Python trace replay, writeback reconstruction, and computed recovery-state reconstruction use the same LCG and selection algorithm. Erase selection runs independently for each program unit (two bytes on `STM32F1FlashController`, eight bytes on `STM32L4FlashController`, and four bytes on the other listed flash backends).

The string form applies one outcome to all cuts. For the list form, a concrete plan spreads each operation kind's cuts across the listed modes by positive integer weight, interleaved, with `torn_word_seed` rotating the starting offset (matching `mram_torn_word`; a point replayed without a plan falls back to the seeded SplitMix64 per-point draw). Because assignment depends on the concrete plan, pin a cut with `torn_word_overrides` or `--torn-word-mode` when reproducing it in a narrower rerun or bisect trial. A listed outcome is recorded as `torn_word` on every non-control result and copied into `failures[]` and `fault_evidence[]`; phase-two compound results record `p1_torn_word` and `p2_torn_word`. `TORN_WORD_CHOICES`, `TORN_WORD`, and `TORN_WORD_SEED` are the corresponding Robot variables.

`torn_word` and `mram_torn_word` are mutually exclusive. Use `mram_torn_word` for MRAM and its existing ECC-specific outcomes. The loader rejects `torn_word` on an MRAM platform and on a readable platform description without a supported flash peripheral. Runtime setup also refuses an explicitly selected outcome if the resolved peripheral does not expose `TornWordMode`; trace replay deliberately uses the Python path because the native replay engine implements only the historical `fixed` result. Omitting `torn_word` emits no new Robot variables and preserves existing plans and results.

### Completed marginal operations and delayed decay

`marginal_operations` is an opt-in execute-mode model for a program or erase
that completed while the supply was inside a low-voltage window before a cut.
The firmware reads the completed value and can verify it in the same boot. The
selected cells change only when the configured later trigger is reached.

```yaml
fault_sweep:
  evaluation_mode: execute
  fault_types: [power_loss]
  points: ["w[41]"]
  boot_cycles: 2
  marginal_operations:
    window_us: 75
    bit_fraction: 0.125
    decay: next_reset       # or {boots: 2} or {retention_us: 5000000}
    seed: 1234
    direction: auto         # NOR: program -> erased, erase -> pre-erase data
```

The ordinary point selector names the completed operation nearest the cut.
`w[N]` selects program operation `N`; `e[N]` selects erase operation `N` and
requires erase points to be enabled as usual. The model places completion
halfway through the configured interval before the cut and records the named
selector, distance before the cut, and whether it is inside the window. That
placement is a modelling choice, not a measured device timing. The runtime
also records the selected operation, configured window, pre-operation and
completed bytes, selected bit positions, trigger, actual decay event, ECC word
classification, immediate verification result, and every later boot
observation under `marginal_operations`. JSON keeps the complete block. JUnit
adds it to the point, SARIF adds it to the affected-point properties, HTML
renders it in the fault-evidence table, `tardigrade debug` returns the same
point record, and an exported reproducer copies it into
`state/persistent_state.json`.

`bit_fraction` is in `(0, 1]`. At least one eligible bit changes when the
selected operation has an eligible transition. The seed, operation kind,
operation index, address, and configured fraction determine the selected bits;
point order and sharding do not. For the `boots` trigger, `boot_cycles` must
reach the requested boot. Retention time advances Renode's emulated clock, not
host wall time.

The loader refuses state evaluation, distinct-state/recovery-state search,
writeback durability, compound or non-power-loss fault types, and combinations
with interrupted-operation outcomes. Trace replay is bypassed in favor of the
live execute path, because a replay snapshot has no same-boot verification or
emulated-clock interval. A selected operation that is overwritten later in
the same boot is also refused; select the final operation for that storage
span. MRAM requires an explicit direction taken from that part's documentation,
and one-time-programmable memory is not supported.

On STM32L4, one changed bit in a 64-bit double word uses the existing
correctable marker and `FLASH_ECCR.ECCC`/ECC interrupt path. Two or more use
the existing uncorrectable marker and `FLASH_ECCR.ECCD`/NMI path. Other
backends return the deterministically decayed bytes normally.

#### Manufacturer statements and modelling choices

The following facts come from manufacturer documents:

- Nordic documents that nRF52840 erased bits are `1`, programming can only
  move them to `0`, and an incomplete partial erase leaves page bits undefined.
  See the [nRF52840 NVMC product specification](https://docs.nordicsemi.com/r/bundle/ps_nrf52840/page/nvmc.html).
- ST lists voltage instability during programming as a contributor to flash
  failure. It also documents that resetting a disturbed flash write can
  produce ECC errors, with multi-bit errors easier to reproduce than a
  consistent single-bit error. See
  [AN5342, ECC testing in flash memory](https://www.st.com/content/st_com/en/technical-documents/an5342--how-to-use-error-correction-code-ecc-management-for-internal-memories-protection-on-stm32-mcus-stmicroelectronics_asset/chunk-003-topic-an5342-test-ecc-flash.html).
- ST cautions that hardware ECC is intended for wear errors and does not
  reliably identify interrupted program or erase operations. See
  [AN4894, high-cycle flash data](https://www.st.com/content/st_com/en/technical-documents/an4894-how-to-use-eeprom-emulation-on-stm32-mcus-stmicroelectronics_asset/chunk-003-topic-an4894-high-cycle-data-area-of-flash-memory.html).
- Nordic specifies retention and endurance limits, but not a per-bit decay
  distribution for operation near a supply cut. See the
  [nRF52840 absolute maximum ratings](https://docs.nordicsemi.com/r/bundle/ps_nrf52840/page/abs_max_ratings.html).

Everything else in this feature is explicitly a modelling choice: the window
selects the named operation instead of simulating an analog voltage waveform;
the value reads correctly until the trigger; the configured fraction is
rounded up; eligible bits are sampled deterministically; NOR program decay
moves toward erased data while marginal erase restores pre-erase data; reset,
boot-count, and retention triggers are discrete; and changed-bit count selects
the STM32L4 ECC path. These choices are fault-campaign controls, not claimed
device failure probabilities or retention predictions.

### Trace-replay live cross-checks

```yaml
fault_sweep:
  trace_replay_cross_check_every: 100 # default; 0 disables
```

Execute-mode campaigns on fast-flash and MRAM backends can rebuild a power-cut
state from the calibration trace instead of emulating Phase 1 for every point.
MRAM uses its exact program trace rather than the legacy integer write trace;
this retains the complete intended byte sequence when the program unit is
wider than eight bytes and keeps that unit as one interruptible operation.
When `tracking_start_address` is nonzero, calibration also records the complete
MRAM bytes and uncorrectable-word marks at the tracking boundary. Replay starts
from that authenticated base instead of the initial image, so programs made
before the boundary remain present. A missing, truncated, or backend-incomplete
base is refused rather than falling back to an inexact reconstruction.
Among the planned cuts of each kind, for every cut whose zero-based fault index
is divisible by `trace_replay_cross_check_every` (index `0` when planned), the
sweep also runs the live fault-injection path to the cut and stops before
recovery. If no planned cut after index `0` qualifies, the last planned cut with
index `> 0` is checked as well (`interval_with_later_cut_fallback`) so live
cross-checks still validate reconstruction after completed operations. The
index-based selection is stable across batching, worker counts, and heuristic
point ordering, and the check adds no fault points to the plan.

Setting `first`, `last`, or `every_sampled` in the `trace_replay_cross_check`
mapping switches selection to **position mode** (`first` and `last` are
booleans selecting or excluding the first/last planned cut of each kind, and
`every_sampled` selects every Nth planned cut by position). In position mode,
the `trace_replay_cross_check_every` interval rule is not applied unless
`every` is also explicitly set inside the `trace_replay_cross_check` mapping.

Program-history comparisons exclude non-program store entries. The
persistent-state byte comparison verifies the resulting store contents.

The comparison covers every byte in the backend region restored for the
recovery boot, all MRAM uncorrectable-word marks, and any named persistent
values represented by the shared recovery-state model. It runs for native and
Python write replay, all configured flash and MRAM torn-word outcomes, and the
Python reconstruction used by `durability_model: writeback`. A flash outcome
list uses the same per-cut draw and `torn_word_seed` for the replayed and live
program or erase.

`interrupted_erase` points are rebuilt from the calibration write and erase
traces like program cuts, and a sampled one is compared with a live cut that
stops before recovery. An erase cut is rebuilt only when the write trace holds
every write that completed before the erase (`writes_at_this_point` in the
erase trace, counted from write 1 without a gap). Calibration can export an
erase trace without such a write trace, for example when its coarse pass ends
on `success_terminal`, `success_terminal_after_reset`, `stimulus_complete`, or
`no_boot_settled_writes` and no fine trace pass follows. Such an erase cut runs
live instead, and its row records `signals.trace_replay_mode: execute` and
`signals.trace_replay_fallback` with `reason:
write_trace_does_not_cover_erase_cut`, `writes_before_erase`, and
`writes_in_trace`. An erase that precedes every write is still rebuilt from the
erase trace alone.

`multi_sector_atomicity` points keep their live execute-mode verdict path. A
sampled one additionally computes the calibration-derived cut state with the
selected outcome and compares it with the same live pre-recovery snapshot; when
the write trace does not cover the erase, the point runs live without the
comparison and records the same `signals.trace_replay_fallback`. When the
campaign replayed or cross-checked any other cut, a selected cut that ran live
without a comparison is listed under `missing_cuts` in
`summary.runtime_sweep.trace_replay_cross_check`, like any other selected cut
that recorded no cross-check.

The live check also records the actual write and erase prefix. Replay, the
live cut and this comparison take the writes that precede a cut from one rule
(`completed_writes_before_cut` in `scripts/recovery_state.py`): a write cut
`N` follows writes `1..N` and interrupts write `N + 1`, at any index, including
one past `max_writes` or `max_writes_cap`; an erase cut follows the writes its
erase recorded in `writes_at_this_point`. If the live prefix differs
from calibration before the cut, the error says that pre-cut execution
diverged and names the first differing operation. Otherwise a state mismatch
names the first differing address or uncorrectable word and gives the replayed
and live values. A mismatch is an infrastructure error, never a finding: the
point has no outcome verdict, the campaign is incomplete, and
`summary.runtime_sweep.point_counts.trace_replay_cross_checks` reports `run`,
`passed`, and `failed` separately from fault-point counts. The point remains in
its kind's `run` count and increments that kind's `infrastructure_error` count.
A backend selected for a sampled check must expose exact write and erase traces
plus an immediate fault snapshot;
missing capability is refused as an infrastructure error rather than silently
disabling the check.

#### Streaming program traces from custom word-granular models

Custom MRAM or other word-granular memory peripherals can opt into the native
streaming path by exposing `ProgramTraceCount` and a public
`DrainProgramTraceContexts()` method. The method must return an `IEnumerable`
whose records expose these public fields or properties:

| Member | Contract |
|---|---|
| `Index` | One-based program index. Records are yielded in strictly increasing order. |
| `Offset` | Signed byte offset from the memory peripheral's base. It must be non-negative and the complete record must fit within `Size`. |
| `Width` | Positive program width in bytes. |
| `Intended` | Byte array issued by the CPU, exactly `Width` bytes. |
| `PreProgram` | Bytes present immediately before the program, exactly `Width` bytes. |
| `PostProgram` | Bytes present immediately after the program (including a torn result), exactly `Width` bytes. |
| `Faulted` | Boolean indicating that this program was interrupted. |
| `PC` | Optional issuing program counter as an integer; use zero when unavailable. |
| `CallContext` | Optional call-context/corpus key string; use null or an empty string when unavailable. |

`ProgramTraceCount` is read before enumeration and must equal the number of
records yielded. The iterable must produce records lazily rather than first
assembling a CSV or one large string. Each record and its three byte arrays
must remain valid until the consumer advances past that record. The sweep
enumerates a capture once, after trace collection stops; a model may release
per-record call-context storage as each record is yielded, but it must not
invalidate later records. A controller wrapper may forward the same method and
record type from its backing memory. `MappedMRAMTracker`, `NVMemory`,
`NVMemoryController`, and `GenericNvmController` are reference implementations.

Models without this interface continue to use `ProgramTraceToString()` when it
is available, which is correct but materializes the complete trace.

### MRAM torn-word mode

<!-- docs-test: context=mram_platform -->
```yaml
fault_sweep:
  mram_torn_word: half # half, half_retain, untouched, erased, programmed, uncorrectable, or corrupted
  mram_torn_word_seed: 0 # optional 32-bit PRNG seed for corrupted mode (default: 0)
```

`mram_torn_word` selects what a `power_loss` fault leaves in an MRAM program word when it interrupts a program in `MappedMRAMTracker`, `NVMemory`, or MRAM trace replay:

- `half`: default mode. The lower half of the programmed word receives the new bytes and the upper half receives `EraseFill`.
- `half_retain`: the lower half of the programmed word receives the new bytes and the upper half keeps the bytes that were in storage before the interrupted program began.
- `untouched`: the faulted word keeps the bytes that were in storage before the interrupted program began. A word that was already marked unreadable by an earlier `uncorrectable` cut stays marked, in the peripheral models, in trace replay and in computed recovery states alike; every other mode except `uncorrectable` rewrites the word and clears such a mark.
- `erased`: the faulted word is filled with `EraseFill`.
- `programmed`: the faulted word receives the full intended program bytes before the CPU stops.
- `uncorrectable`: models an embedded MRAM macro whose word-level ECC rejects a partially programmed codeword. Storage retains the pre-program bytes (`untouched`) and the word is marked unreadable. Any CPU read overlapping a marked word raises a bus error to the CPU (BusFault on ARMv7-M/v8-M when `SHCSR.BUSFAULTENA` is enabled, otherwise HardFault) so the target's fault handler runs. Programming or erasing the word clears the mark. Tooling reads (snapshots, image hashing, memory checks) still return the stored bytes without raising and report the marked word(s). Recovery observations record the marked word's address and whether the target `recovered`, `stalled`, or `faulted`.
- `corrupted`: models the ECC miscorrection or missed multi-bit error case. The word stores the intended bytes with 3 to 5 distinct bits flipped deterministically from `mram_torn_word_seed` (or `CorruptionSeed`, mixed with the write index and word offset), and reads return the corrupted bytes with no bus error.

A row whose cut marked a word lists the addresses still marked after the boot
in `signals.uncorrectable_words_remaining`. With
`fault_sweep.report_uncorrectable_marks: true` every mark that survives a boot
is reported, wherever it lies and whichever cut made it. The list is then also
recorded for marks an earlier cut or update phase left that the row's own cut
did not make, and `uncorrectable_marks` is written beside every such list and
pairs each address with the profile's named persistent regions that contain
it. The lists appear in the row's `signals`, in each boot-cycle record's
`signals`, in `phase2_fault.recovery_boot_signals` for the boot between two
cuts, in each chain cut's `recovery_boot_signals`, and in the output of a
standalone reproducer bundle. The option is off by default, and a report
written without it is the report earlier versions wrote; `rejudge` adds the
region entries to a saved report when the profile sets the option, from the
lists that report recorded.

```yaml
fault_sweep:
  report_uncorrectable_marks: true
```

```json
"uncorrectable_marks": [
  {"address": "0x10100208", "region": "range:record_b", "regions": ["range:record_b", "slot:exec"]},
  {"address": "0x10105000", "region": null, "regions": []}
]
```

`regions` holds every containing region, smallest first, and `region` is the
first of them. Region identifiers are `slot:<name>`, `range:<name>` for a named
`memory.persistent_ranges` entry, `partition:<name>` for
`memory.postmortem_partitions`, `metadata:<name>` for
`metadata_fault_regions`, `persistent:<field>` for a
`persistent_state_layout` field, `nvs` and `bootloader`. A mark outside all of
them, such as one in free space, has `region: null`; comparing the list across
a row's boot cycles shows whether the firmware rewrote or erased the word
before using it again. A state probe can still query one range with
`uncorrectable_words(address, size)`.

#### Choosing a mode for parts with and without word ECC

- **Parts with built-in word ECC** (common on embedded MRAM macros that compute parity over the whole program word and write data and parity together): a power cut mid-program produces a partially programmed codeword, never a clean split between lower and upper data halves. Do **not** rely on `half` or `half_retain` for such parts. Instead, use:
  - `uncorrectable` (primary): tests that recovery code handles the bus error raised when reading a record that was mid-program at power loss rather than crashing in an unhandled HardFault/BusFault.
  - `programmed` / `untouched`: bounds the benign cases where the interrupted codeword either corrected silently to the intended word or never left the previous valid codeword.
  - `corrupted`: tests that integrity checks (CRCs, hashes, sequence/commit markers) reject wrong data if a multi-bit error escapes or miscorrects through ECC without raising a bus fault.
- **Parts without word ECC** (or where the write path splits a word into sub-word bus/program phases without whole-word parity): `half`, `half_retain`, `untouched`, `erased`, and `programmed` model byte-level tearing directly.

`profile_loader.py` rejects unknown `mram_torn_word` values, rejects `mram_torn_word` (and `mram_torn_word_seed`) on non-MRAM backends unless `include_erase_fault_points: true` is configured, rejects `uncorrectable` on backends without uncorrectable read-fault support, and rejects `uncorrectable` when `evaluation_mode: state` or `durability_model: writeback` is configured (neither can model live CPU read faults on an interrupted word). At runtime, `run_runtime_fault_sweep.py` sets `MramTornWordMode` (and `MramTornWordSeed`) on the backend peripheral when exposed and refuses `uncorrectable` or non-default live modes when the peripheral lacks support.

#### Per-cut torn-word outcomes

A single mode applies the same outcome to every cut. On real parts the state a cut leaves varies from cut to cut, so a profile can instead list modes and have each fault point draw one:

<!-- docs-test: context=mram_platform -->
```yaml
fault_sweep:
  mram_torn_word: # each cut draws one; a bare name has weight 1
    - half_retain: 3
    - untouched
    - corrupted: 2
  mram_torn_word_seed: 7 # seeds the draw (and corrupted-mode bit flips)
  mram_torn_word_overrides: # optional exact assignments; modes must be in the list
    e[0]: untouched
    program[17]: corrupted
  require_judged_points_per_mode: true # optional fail-closed coverage gate
expect:
  findings_per_mode: true # or a list such as [untouched, corrupted]
```

- A concrete campaign plan distributes each operation kind's selected cuts across the listed modes according to their weights. When enough cuts exist, every mode receives at least one program cut and one erase cut; assignments are interleaved rather than clustered. The complete kind-qualified plan is passed unchanged to every batch and worker, so sharding does not rebalance it.
- A fallback draw for an independently replayed point mixes `mram_torn_word_seed`, the operation kind, and the fault index. Program and erase cuts at the same numeric index therefore draw independently.
- Weights are positive integers; a mode's share of points tends to its weight over the total. Each mode may appear once. A one-entry list draws every point from that mode but still records it.
- `mram_torn_word_overrides` assigns a listed mode to an exact `program[N]` / `w[N]` or `erase[N]` / `e[N]` cut. Overrides participate in the per-kind allocation, so the remaining cuts are used to fill the other modes' shares. Flash profiles use the analogous `torn_word_overrides` mapping.
- The string form (`mram_torn_word: untouched`) keeps its existing meaning: one mode for every cut, no per-point draw, and no new result fields.
- Every listed mode is validated as if it were set alone: `uncorrectable` anywhere in the list is rejected under `evaluation_mode: state`, `durability_model: writeback`, or a backend without uncorrectable read-fault support.
- The drawn mode is recorded on every non-control fault point result as `mram_torn_word`, and carried into each categorized failure (`failures[]`) and `fault_evidence[]` entry of the sweep summary, so an issue point names the outcome that produced it. Points whose fault type does not use torn words (for example `bit_corruption`) still record the mode the backend held for that point.
- `point_counts.kinds.<kind>.modes.<mode>` reports `planned`, `evaluated`, `judged`, and `findings` for list-form campaigns. `require_judged_points_per_mode: true` requires every listed mode to have a judged point for every requested point kind. `expect.findings_per_mode: true` requires a judged finding from every listed mode; a list restricts that requirement to the named modes. Failures name the missing mode and kind. These keys are opt-in, and the string form retains its prior counts and verdicts.
- A `phase2_fault` point draws independently for its first and second cut, using each cut's own fault index. The first draw remains the top-level `mram_torn_word` for compatibility, and `phase2_fault.p1_mram_torn_word` plus `phase2_fault.p2_mram_torn_word` record both draws. Other compound points (`multi_fault` and cascading write/erase) continue to use the point's one drawn mode for all their cuts.
- The profile loader passes the list to the sweep as the Robot variable `MRAM_TORN_WORD_CHOICES` (`mode:weight,...`), alongside `MRAM_TORN_WORD` (set to the first listed mode) and `MRAM_TORN_WORD_SEED`. Leaving `MRAM_TORN_WORD_CHOICES` empty runs single-mode.

#### Adjacent words in different outcomes

A cut in the modes above changes one program unit. When firmware programs
several units in a row, a supply that collapses during one of them can also
catch the unit programmed just before it, and the two need not fail the same
way:

<!-- docs-test: context=mram_platform -->
```yaml
fault_sweep:
  mram_torn_word: [untouched, uncorrectable, corrupted]
  mram_torn_word_seed: 7
  mram_torn_word_adjacent: true # default: false
```

With `mram_torn_word_adjacent`, a `power_loss` program cut whose interrupted
program directly follows a program of the adjoining unit also leaves that
earlier unit torn. Adjoining means the same width, the unit directly below or
above the interrupted one, and no erase issued between the two programs.
The interrupted unit takes the cut's own mode as before. The earlier unit
takes a different listed mode, picked from the seed and that program's index
(weights apply among the remaining modes), and holds exactly what a cut of
that program in that mode leaves: its pre-program bytes for `untouched`, the
pre-program bytes plus an unreadable mark for `uncorrectable`, the intended
bytes with flipped bits for `corrupted`, and so on. Only `uncorrectable`
leaves a mark on it; no other mode restores a mark its completed program had
cleared. A cut with no such program before it (the first write, a write after
an erase, a write elsewhere) is unchanged.

The option needs a memory-mapped MRAM backend, `evaluation_mode: execute` and
the list form of `mram_torn_word` with at least two modes, and is refused with
`durability_model: writeback`, `phase2_fault`, `multi_fault`,
`marginal_operations` and `sweep_strategy: distinct_states`. These are checked
again on the effective settings before calibration, so
`--evaluation-mode state` or a single `--torn-word-mode` on such a profile is
refused. Erase cuts are not affected. The outcome is applied to the post-cut
persistent state the recovery boot starts from: trace replay computes it while
rebuilding the cut, and a live cut rewrites the earlier unit in the
peripheral's cut snapshot, so a sampled
[trace-replay cross-check](#trace-replay-live-cross-checks) compares both
units. A live cut takes everything from the run it interrupts: the programs
and the erases its memory model recorded up to the interrupted program, so the
pair, the erase order between the two programs and the earlier unit's previous
bytes are that run's own, whatever calibration saw. It needs no calibration
trace, and works with `--no-trace-replay` and in component audits. A fault
point where it applied records
`mram_torn_word_adjacent: {mode, write_index, address, width}` beside its
`mram_torn_word`; a point without the key had no adjoining program.

`debug` replays such a point under the cut's recorded mode and applies to the
adjoining program exactly what the row records: the recorded mode on the
recorded unit, or nothing for a row without the key. Nothing is drawn again,
so a row made under a command-line list reproduces from a profile that does
not hold that list, and a replay in which the recorded program is not where
the row says stops with an error. The replayed uncorrectable marks are
compared with the row's, also when the row has none. `export-repro`
reconstructs such a row by that replay; without an emulator it refuses the
row, because offline reconstruction would leave the adjoining program
completed. A `--reproduction` block passed with the report resolves to its
row; a program cut with no row behind it is refused by both commands,
because only the row records the adjoining program. Because the computed first-cut state of a cut does not include
the neighbour, a profile with the option reports no first-cut state
identities. This is a modelling choice for campaigns, not a measured failure
distribution of any part.

#### Exact-cut expectations

Use `expect.points` when a particular program or erase cut must retain a known
result even though the rest of the campaign has aggregate expectations:

```yaml
expect:
  points:
    e[0]:
      status: cut_and_judged
      effective_outcome: success
      initial_boot_outcome: success
      fault_injected: true
      torn_word_mode: programmed
      matched_allowed_image: exec
      memory_checks_ok: true
```

Each entry may require any subset of `status`, `effective_outcome`,
`initial_boot_outcome`, `fault_injected`, `torn_word_mode`,
`matched_allowed_image`, and `memory_checks_ok`. `initial_boot_outcome` does
not promote a successful later recovery boot, and `torn_word_mode` is the
mode actually drawn for that cut. A missing result or a field
mismatch fails the audit and names the exact cut and field. If CLI
range bounds, `--fault-step`, `--quick`, `--max-cuts`, or an explicit
`fault_sweep.points` list exclude an otherwise available configured cut, the
report records it as `not_requested` without changing the verdict. Add
`--require-expected-points` when every configured exact cut must be inside the
requested plan. `--assert-expected-points` makes a mismatch return assertion
status even when `--no-assert-verdict` is set. Profiles without
`expect.points` retain their existing verdicts and reports.

Backends that take a per-cut MRAM mode are the ones that honor `mram_torn_word`, since the sweep sets `MramTornWordMode` on the backend before each point:

- Program (write) cuts: `MappedMRAMTracker`, `NVMemory` (directly or through `NVMemoryController` / `GenericNvmController`), and MRAM Python trace replay.
- Erase cuts (`include_erase_fault_points: true` or `interrupted_erase`): the MRAM and NVMemory backends above, plus `An521NvmInterceptor`, `NRF52NVMC`, `STM32F4FlashController`, `STM32F4FastFlash`, `STM32H7FlashController`, and `STM32H7FastFlash`. This legacy compatibility path is unchanged; new flash profiles should use `torn_word`.

### Erase fault points

```yaml
fault_sweep:
  fault_types: [power_loss]
  include_erase_fault_points: true # default: true when fault_types includes interrupted_erase or multi_sector_atomicity; otherwise false
  require_planned_points_per_kind: false # default: false; set true to fail when a requested kind plans 0 points
  points: ["w[0]", "e[0]"] # optional explicit single-cut list (index and kind)
  torn_word: partial_bits # optional; omitted profiles retain their existing result
```

When `include_erase_fault_points` is omitted, it defaults to `true` if `fault_types` includes `interrupted_erase` or `multi_sector_atomicity` (or if erase-first `phase2_fault.chains`/`pairs` or erase `points` are configured) and `false` otherwise, so a `power_loss`-only sweep cuts power only during program/write operations. Explicitly setting `include_erase_fault_points: false` while declaring erase-first `phase2_fault.chains`/`pairs`, `first_fault_types: [interrupted_erase]`, or erase entries in `fault_sweep.points` is rejected with `ProfileError`.

When `include_erase_fault_points: true` is set:

- Calibration counts erase operations (`total_erases`) and captures an erase trace across all built-in NVM and flash backends (`MappedMRAMTracker`, `NVMemoryController` / `NVMemory`, `GenericNvmController`, `An521NvmInterceptor`, `NRF52NVMC`, `STM32F4*`, `STM32H7*`, and `CFIFlash`).
- The fault planner appends one interrupted-erase fault point (`fault_type: "e"`) for every calibrated erase operation (deduplicated if `interrupted_erase` is also listed in `fault_types`), in addition to program fault points.
- Each fault point result, categorized failure, `fault_evidence` entry, `mram_uncorrectable_reads.observations` entry, recovery-coverage point descriptor (`first_reached_by`, `first_cut_only_block_reached_by`, `coverage_by_boot`), and invariant violation that identifies a fault point carries `point_id`, such as `"w[0]"` or `"e[0]"`. Program and erase results also report `operation_kind` (`"program"` or `"erase"`). The sweep summary groups totals in `operation_kind_points`, `operation_kind_issue_points`, and `operation_kind_bricks`.
- Explicit point lists in `fault_sweep.points`, `phase2_fault.pairs`, `phase2_fault.chains` (2 to 8 cuts), `multi_fault.sequences`, and `tardigrade debug --point` accept kind-qualified syntax copied directly from report labels (`w[0]`, `e[0]`, `w[0] -> e[1]`, `w@0`, `e:0`, or `[0, "interrupted_erase"]`), keeping program point `0` and erase point `0` distinct.
- When any requested fault kind yields zero planned points (for example, `interrupted_erase` or `include_erase_fault_points: true` on a target that performs 0 erases), `point_counts.kinds.<kind>` marks `zero_planned_points: true` (`status: "zero_planned_points"`, `note: "requested fault kind yielded zero planned points"`), `point_counts.zero_point_kinds` and `summary.runtime_sweep.zero_point_fault_kinds` list the zero-point kinds, and text/Markdown/HTML point-count tables annotate the row with `zero planned points`. Setting `fault_sweep.require_planned_points_per_kind: true` makes a zero-point requested kind an immediate planner and verdict error.
- An explicit `torn_word` selects `fixed`, `untouched`, a complete erase (`programmed`), or `partial_bits` as described above. Without it, the legacy `mram_torn_word` compatibility behavior remains:
  - `half` / `half_retain` (default): the first half of the erased span is filled with `EraseFill` and the second half retains the pre-erase bytes (matching partial-page flash erases).
  - `untouched`: the entire span retains its pre-erase bytes unchanged (power cut just before the erase commits).
  - `erased` / `programmed`: the entire span is filled with `EraseFill` (erase completed immediately before power failed — tests power cuts between an erase and the subsequent program).
  - `uncorrectable` (on `MappedMRAMTracker` and `NVMemory` / `NVMemoryController` / `GenericNvmController`): storage retains pre-erase bytes and every program unit in the interrupted erase span is marked uncorrectable so subsequent CPU reads raise a bus error / HardFault.
  - `corrupted`: the span is filled with `EraseFill` with deterministic multi-bit flips per program unit seeded from `mram_torn_word_seed`.

### Phase 2 timing

```yaml
fault_sweep:
  phase1_wall_timeout_s: 60.0 # optional wall-clock budget for Phase 1 setup / cut-1 boot
  phase2_time_slice: "0.05" # emulation slice for recovery boot (default: calibration_time_slice)
  phase2_wall_timeout_s: 30.0 # wall-clock budget per regular recovery boot (default: 30)
  runfor_watchdog_timeout_s: 300.0 # non-returning RunFor guard (default: 300)
  progress_stall_timeout_s: 10.0 # emulated-time threshold for zero-progress stall detection
  fault_handler_early_stop: self_branch # optional: off (default) | self_branch | any | {mode, symbols, addresses}
  skip_followup_on_terminal_fault: true # optional: skip follow-up cycles after terminal fault with no NVM writes (default: false)
  allow_followup_timeout: false # optional: fail closed on unresolved follow-up cycle timeout by default (also accepted under expect)
  stimulus_early_stop: immediate # optional: off (default) | slice | immediate | {mode, settle_s, response_timeout_s}
  workers: 1 # optional default worker count for ordinary sweeps (overridden by explicit --workers N)
  require_evaluated_points_per_kind: false # optional: fail closed if any planned operation kind evaluates zero points
```

Recovery after a replayed cut uses the same halt targets, fault-handler and
stimulus early stops, stall rule and execution evidence as recovery after a
live cut. Explicit halt symbols and addresses apply even with
`fault_handler_early_stop.mode: off`. A zero `progress_stall_timeout_s`
disables stall detection; it does not disable configured halt targets.

`phase2_time_slice` controls the emulation time per slice during Phase 2 recovery boot (and `phase1_wall_timeout_s` optionally bounds wall-clock time for Phase 1 / cut-1 boots). Defaults to the calibration slice. Larger values mean fewer IPC round-trips but coarser progress detection. When `fault_sweep.calibration_time_slice` is explicitly declared, calibration phase 1 honors it even when `calibration_stop` is omitted (falling back to `1.0` s only when `calibration_time_slice` is omitted). When a profile uses a long single slice (for example, `3.5` seconds for post-boot host stimulus), enabling `fault_handler_early_stop: self_branch` (or `true`) installs a dynamic CPU execution hook whenever a Cortex-M fault exception targets a provable self-branch (`b .` / `b.w .`, including unconditional branch trampolines) and halts the CPU on the first handler instruction rather than spinning through the full slice. Use `fault_handler_early_stop: any` (or `{mode: self_branch, symbols: [...], addresses: [...]}`) when your firmware's fault or halt handlers are known to be non-returning loops; profiles with recoverable fault handlers that trigger a system reset should keep `self_branch` or `off`. Setting `skip_followup_on_terminal_fault: true` skips remaining `boot_cycles` when cycle 0 hits a provable terminal fault or CPU lockup with zero persistent writes/erases — including when declarative `machine_properties` (or its `peripheral_properties` alias) is configured, or when `boot_cycle_hook` declares `mutates_state: false` or `skip_on_terminal_fault: true` (via mapping syntax `{path: ..., mutates_state: false}` or `boot_cycle_hook_mutates_state: false` / `boot_cycle_hook_skip_on_terminal_fault: true`). Use top-level `machine_properties: {"sysbus.cpu": {"PerformanceInMips": 80}, ...}` to declare CPU or peripheral properties that Tardigrade applies automatically on machine creation (before deriving `max_step_limit`), cold reset, snapshot restore, follow-up boot cycles, and exported reproducer bundles without needing a `setup_script` or `boot_cycle_hook`.

By default, an unresolved follow-up cycle timeout after a passing cycle 0 fails closed: the row is marked unverified (`verified: false`, `status: "infrastructure_failure"`, `error_kind: "followup_timeout"`), counted as a timeout point in `campaign_integrity`, and fails the verdict (preserving any concrete cycle-0 failure). Set `fault_sweep.allow_followup_timeout: true` (or `expect.allow_followup_timeout: true`) only when follow-up cycle timeouts are deliberately tolerated; tolerated occurrences are listed under `summary.tolerated_followup_timeouts`. The opt-in excuses the timed-out cycle only. A concrete failure on an earlier follow-up cycle (`[success, hard_fault, timeout]`) is still an issue point with the `recovered_after_failure` reason, and a concrete failure on the last cycle after an earlier timed-out cycle (`[success, timeout, hard_fault]`) is the row's `effective_outcome`. Without the opt-in the row stays unverified and the failing cycle is counted as an issue point as well.

With `stimulus_early_stop: off` (the default), a recovery boot stops at its first success signal even when stimulus frames are still queued, so queued frames may never be delivered. Enabling `stimulus_early_stop: immediate` (or `true`) defers early success termination (`pc_captured`, `vtor_captured`, `success_terminal`, `approved_image_running`) across slices while `stimulus` still has undelivered frames or unmatched `response_predicate` entries for the current boot (stopping deferral immediately if the CPU enters a Cortex-M fault exception `IPSR` 2–6 or lockup), and halts the CPU mid-slice once a response-matched final stimulus completes and all configured `success_criteria` (including `memory_checks` and markers) hold (cancelling the halt automatically if the callback dynamically queues another frame; fire-and-forget frames without a `response_predicate` do not halt mid-slice on delivery). Use `stimulus_early_stop: slice` (or `{mode: slice, settle_s: 0.05, response_timeout_s: 0.5}`) to defer termination while stimulus is pending and stop cleanly at the next slice boundary (optionally after `settle_s` emulated seconds) without halting mid-slice — including during clean `update_sequence` setup and follow-up cycles run under calibration — allowing profiles driven by host stimulus to use short `phase2_time_slice` windows instead of burning a worst-case slice on every passing recovery and follow-up boot. Optional `response_timeout_s` (also configurable per frame on `stimulus.queue_frame()` / `stimulus.queue_exchange()`, defaulting when omitted to half the boot's slice budget on multi-slice boots or the full slice on single-slice boots, measured from each frame's delivery) expires overdue unanswered responses—and any frames still pending on the final slice—by recording a structured `status: "response_timeout"` event, cancelling dependent `handoff: "response"` frames queued behind the overdue item, and releasing the live boot for normal classification and invariant evaluation (including `stimulus_completion`, rather than turning a boot whose success checks already held into `timeout`). Standalone reproducer bundles exported via `tardigrade export-repro` mirror the same `stimulus_early_stop` and `response_timeout_s` semantics. `phase2_wall_timeout_s` bounds the wall-clock time for each regular execute/replay recovery boot and defaults to 30 seconds. It is checked after a `RunFor` slice returns, so firmware state produced by that slice is evaluated first even when the phase budget passed while Renode was running. The outer Renode/Robot timeout remains the hard cap for the run. Specialized Phase 2 fault-injection paths may use their own larger budget. See [Performance and speed tuning](performance-tuning.md) for a diagnostic guide to choosing timing and early-stop settings.

`runfor_watchdog_timeout_s` is an independent wall-clock guard for an individual `RunFor` call that does not return. It defaults to 300 seconds, ten times the ordinary Phase 2 wall limit. Loaded-host measurements included returning slices of 35.5 seconds and 70–86 seconds, so the default leaves more than three times the measured maximum while still bounding a genuine Renode hang. Set it above the longest plausible slice for the profile and host; changing a phase wall limit does not change this guard. Before every `RunFor`, the runner also rejects an instruction fetch from the dynamically compiled `NVMemory` storage peripheral because Renode 1.17.1 raises a fetch fault and locks up before running the instruction. Unmapped addresses, architectural lockup addresses, and other non-memory peripherals remain firmware observations for the existing outcome evaluator. An `NVMemory` instruction fetch, a `RunFor` exception, or a watchdog expiration produces a per-point `infra_error` with the PC and diagnostic instead of leaving the batch to its outer timeout.

An instruction-fetch BusFault at an unmapped magic return address ends as
`unmapped_fetch`, with outcome `no_boot` on Cortex-M0+ and Cortex-M4. The
synchronous exception callback captures the address, instruction count,
virtual time and exception number before handler entry. When that callback
is unavailable, two observations of the same unmapped PC establish the
fetch failure even when the instruction counter advances. These observations
are retained in `signals.recovery_execution.unmapped_fetch.progress_samples`
(`pc`, `instructions`, `virtual_s`) together with the observation `source`.
A mapped peripheral prevents this sampled rule from firing.

Cortex-M writes to NVIC priority offsets `0x608..0x7EF` exceed the priority
array in Renode 1.17.1. The tool halts the CPU before such a store reaches
the emulator model and records `no_boot` with stop reason
`invalid_nvic_priority_write`. This covers byte, halfword and word stores
to the NVIC mapped at `0xE000E000`. The attempted access is retained under
`signals.recovery_execution.invalid_nvic_priority_write`, including `pc`,
`address`, `width` in bytes, `value`, `peripheral`, `instructions`,
`emulated_s`, `source`, `message`, `firmware_boot_fault: true` and
`error_kind: invalid_nvic_priority_write`. A skipped function return that falls
into a copy loop can reach this range through a corrupted destination
register. Under the instruction-skip `security` severity model, this
`no_boot` is denial-of-service evidence; `availability` treats it as a finding.

The first instruction-skip point enables the NVIC guard for the emulator
session. It installs its 488 write watchpoints once per live bus and reuses
them across boots and slices. Sessions without instruction skips install
none of these watchpoints. An active emulator
call supplies the CPU observation; accesses from other CPUs or tooling and
accesses between calls do not produce an observation. The watchpoints cover
the NVIC peripheral page; instruction fetches and mapped RAM or flash accesses
outside that page retain their direct memory path.
The protected addresses share one 1 KiB page on the pinned Arm emulator.
Installed hooks add a check of the watched-page list when a TLB entry is
filled, including for other pages. A hit handler is rearmed after the CPU
halts, allowing later instruction-skip points to observe the same address.

Individual emulator calls request at most 0.02 emulated seconds. The guard
checks for fetch failures between calls and through its wall watchdog;
longer profile slices retain their configured total emulated-time budget.
The synchronous fetch stop can emit the first bus and CPU warning pair. When the exception callback is
unavailable, the watchdog samples without an intentional polling delay and
halts after two observations of the same unmapped PC. Host scheduling and
sampling latency affect the number of warning pairs before that stop.
The fault address and observations remain in the report. A progressing
mapped-code run at its wall deadline remains incomplete (`timeout`).

`progress_stall_timeout_s` is the amount of emulated time with no change in the tracked progress signals before the boot is considered stalled. A terminal `no_boot_stall(...)` or `no_progress_stall(...)` observation is treated as `no_boot` when no valid execution is observed. Exhausting the configured emulation, instruction, or wall-clock limit produces a `timeout` outcome and marks the observation incomplete. A captured PC or VTOR proves progress but does not, by itself, prove that the boot completed. Content mismatches observed at a limit remain supporting evidence and are not promoted to findings until a terminal boot result is captured.

### Write-back durability model

Real storage stacks (FTL, NOR flash with write buffering, eMMC) often buffer writes in RAM before committing to physical storage. A bootloader that assumes write-through durability can have latent bugs invisible to direct fault injection. The NuttX nxboot vulnerability (92/94 failure rate) was caused by exactly this: `CONFIG_FTL_WRITEBUFFER=y` buffered writes that the bootloader assumed were durable.

```yaml
fault_sweep:
  durability_model: writeback
  writeback:
    buffer_capacity: auto # writes buffered before eviction (default: one erase sector)
    erase_flushes_domain: false # does an erase force a buffer flush?
    barriers: # addresses that force a buffer flush
      - address: "0x10002000"
```

**`durability_model`**: `"direct"` (default) or `"writeback"`. Direct mode writes go straight to flash. Writeback mode interposes a volatile buffer — writes accumulate and are discarded on power loss unless committed by a configured barrier, capacity eviction, or enabled erase-domain flush.

**`buffer_capacity`**: Number of write operations the buffer holds before evicting the oldest. `"auto"` (default) sets it to one erase sector worth of writes (`erase_size / write_granularity`). Set an explicit integer for a known buffer depth.

The automatic capacity uses the run page size described under
[Memory layout](#memory-layout). For MRAM with `memory.page_size: 4096` and
`memory.write_granularity: 8`, it holds 512 writes.

**`barriers`**: List of addresses that force a complete buffer flush when written. Models explicit `fsync()` / cache-flush instructions. Each entry has an `address` key (hex or decimal).

**`erase_flushes_domain`**: When `true`, erase operations flush the write buffer for the affected domain. Set `true` for storage stacks where erases are synchronous barriers.

`writeback.domains` is reserved for a future per-region buffer model and must
remain `auto`; custom domain lists are rejected during profile validation.

The writeback model only changes the persisted flash snapshot used for Phase 2 recovery. Phase 1 executes against the live, write-through view of the bootloader's writes; this is an optimistic observation and does not model same-boot reads seeing stale data. A Phase 1 success therefore cannot by itself establish hardware-equivalent durability; the reconstructed committed snapshot is the security-relevant Phase 2 check.

Writeback preflight and replay apply to injected fault points. The clean control
executes normally and does not require replay provenance. During fine
calibration, capable backends may temporarily enable address and shadow
tracking so the complete write trace can be exported. Profiles that enable a
trace-dependent selector request that capture automatically; fast runs whose
selectors do not require calibration coverage retain the optimized count-only
path.

Writeback campaigns require a bounded, trace-capable backend so the runner can
reconstruct the committed image. The `nvm_ctrl`/`NVMemoryController` path does
not expose that operation trace and is refused before fault dispatch; such
profiles are configuration fixtures, not executable self-tests. Legacy
three-column traces are accepted only from backends that separately declare a
fixed archived-trace width. Width-bearing CSV traces support 1-, 2-, 4-, and
8-byte events; the fixed-width native binary replay path rejects any trace
containing another width and valid such traces use the width-aware Python
replay. Fixed-width, aligned 4-byte traces from fast-flash backends use the
native replay engine for FIFO capacity eviction, address barriers, and erase
interaction after the CSV and binary traces have been proven identical.
Unsupported models retain the Python replay path; a native failure after
mutation begins is reported as infrastructure failure and is never retried
against the partially rebuilt image. Malformed or provenance-invalid traces
are rejected during preflight, not passed to a fallback. The bundled CFI,
nRF52, STM32F4, STM32H7, and AN521
trace exporters now identify a write width for every new program event. External
width-bearing traces remain supported. Writeback replay also refuses any
backend that explicitly declares `PerWriteAccurate=false`: address-difference
traces cannot establish the ordered operations needed to reconstruct durable
state.

Diagnostics include a barrier audit (detects missing flush barriers between update phases), per-fault dirty-domain state, and a `commit_ratio` metric. The validated barrier diagnostic is preserved in calibration caches and emitted as `calibration.barrier_audit` in the final report.

### Read fault injection

<!-- docs-test: platform=platforms/cortex_m4_flash.repl context=nvm_flash_backend -->
```yaml
fault_sweep:
  fault_types: [power_loss, read_bit_flip]
  read_fault_config:
    target_regions:
      - { start: 0x0000C000, end: 0x00082000 } # exec slot address range
      - { start: 0x00082000, end: 0x000F8000 } # staging slot address range
    bit_flip_count: 1 # bits to flip per faulted read
    fault_probability: 0.01 # probability of fault per read operation
    seed: 42 # deterministic PRNG seed
```

Injects bit-flip faults on CPU reads from NVM, modeling read-disturb effects. Requires a backend that intercepts CPU reads (NVMemory or MRAMMemory — fast-path backends like NVMC expose flash via MappedMemory that the CPU reads directly). Execute-mode only.

## Multi-boot and confirm/rollback

Many bootloaders require the application to confirm a new image within N boots, otherwise they roll back. Model this with `boot_cycles` and `boot_cycle_hook`:

```yaml
fault_sweep:
  boot_cycles: 3
  boot_cycle_hook: path/to/confirm_hook.py
  expected_rollback_at_cycle: 2
```

`boot_cycles` runs the recovery boot N times. Between each boot, `boot_cycle_hook` runs a Python script that can write to NVM (simulating app confirmation). `expected_rollback_at_cycle` tells the `successful_rollback` invariant when rollback should complete.

Before provisioning a point or boot, Tardigrade disarms storage injection and
clears the preceding cut latch. Image loads, storage fills, pre-boot values and
snapshot restores are checked by readback before the boot starts. A failed
write is an infrastructure error identifying the write and address. Completed
runner commands that fail retain their completed rows and retry the remaining
points in isolation. A point that fails alone becomes an infrastructure-error
row carrying its error. The report records completed command failures in
`runner_command_failures` on the runtime summary and a retained row, with the
error, covered `fault_points` and `fault_types`. These failures produce an
error verdict with the `runner_command_failure` cause even when every point
passes in isolation. Timeouts, process crashes and incomplete output also use
isolation; a recovered timeout or crash does not add that cause. A refused
profile or a session that cannot start is reported as an error at that boundary.

Every recorded cycle is judged. When the row's effective boot is the expected outcome, a concrete failure on any other cycle (`no_boot`, `hard_fault`, `wrong_pc`, `misaligned_vtor`, `config_crash`, `config_lost`, `memory_checks_unmet`, `rollback_accepted` or `toctou_corruption`) makes the row an issue point with the `recovered_after_failure` issue reason, whatever the cycle's position: `[hard_fault, success]`, `[success, hard_fault, success]` and `[success, no_boot, success, success]` are all findings. This holds for every `multi_boot_analysis.status`, including `oscillating`, `converged` and `rollback_converged`; a scheduled rollback whose cycles boot a different slot or image without failing is not a finding. For an instruction-skip point under the `security` severity model, a crash or hang on a later cycle is denial of service, as it is on the first boot, and is not an issue point.

### Host stimulus pacing and reset tracking

Setup scripts and Python boot-cycle hooks can queue point-local byte frames with
the global `stimulus` object. A profile can provide default firmware counters:

```yaml
fault_sweep:
  firmware_reset_symbol: system_reset
  stimulus_tick_counter_symbol: scheduler_ticks
  stimulus_scheduler_state_symbol: scheduler_running
  setup_once_per_machine: true
```

For fixed traffic, the same queue can be declared without profile-specific
script code. `stimulus_frames` is accepted at profile level and on each update
phase; phase lists are appended to the profile list. `boot_index` selects the
logical cycle. The runtime queues these entries before it invokes the active
setup script, and the resulting delivery events are the same events produced by
`stimulus.queue_frame`:

```yaml
stimulus_frames:
  - peripheral: sysbus.uart0
    boot_index: 0
    frames: ["prepare", [0x52, 0x45, 0x41, 0x44]]
    idle_symbol: line_idle
    quiet_gap: 3
    not_before_tick: 20
    handoff: response
```

`peripheral` and a non-empty `frames` list are required. `boot_index` defaults
to `0`, `quiet_gap` defaults to `1`, and `idle_symbol` plus
`not_before_tick` use the pacing rules below. The resolved profile section of
the report includes the normalized entries and each phase's combined list.

`stimulus.queue_frame(peripheral, data, boot_index=1,
idle_symbol="line_idle", quiet_gap=3, not_before_tick=20)` installs the idle
hook only while that boot has a frame ready to pace. Frames sharing a boot and
idle symbol are strict FIFO: a gated frame blocks later frames, and the quiet
gap restarts after every delivery. The idle hook is removed while the head
frame awaits its `response_predicate`; `stimulus.observe_response(...)`
reinstalls it when the next frame becomes eligible. With a tick-counter symbol,
repeated idle-hook hits during one scheduler tick do not advance `quiet_gap`.
Quiet ticks accumulated while the line is idle before `not_before_tick` count
toward that gap; the earliest tick and quiet interval are independent gates.
The scheduler-state symbol gates delivery until its value is nonzero. Either
default can be overridden per frame with `tick_counter` or `scheduler_gate`;
`scheduler_running_value` selects a value other than nonzero.

Set `handoff="response"` on a frame when completion of the preceding frame's
response should deliver it directly, without another idle-hook hit or quiet
gap. The scheduler and `not_before_tick` gates still apply; if either blocks
the handoff, normal idle-hook pacing resumes. The delivery event records
`handoff: response` when this path is used.

Idle pacing never sends a frame while the firmware is still handling the one
before it, so a request that arrives during a persistent-memory write is
outside what it can produce. `delivery` selects what releases a frame once it
is next in its FIFO:

- `idle` (default): the pacing above. The frame before it has completed, the
  idle hook has run with the line idle, and `quiet_gap` has elapsed.
- `back_to_back`: the frame before it has been sent. The frame follows at
  once, without waiting for that frame's response, the idle hook, an idle line
  or the quiet gap. A first frame in its FIFO is sent at the first idle-hook
  hit (immediately without an idle symbol).
- `during_operation`: the frame before it has been sent and a memory operation
  is observed. With `operation_symbol` the observation is the CPU reaching
  that symbol, for example the driver routine that programs a word or waits
  for the part to become ready; `after_operations: N` lets the first `N` hits
  pass. Without a symbol the frame needs an `idle_symbol`, and an idle-hook
  hit that finds the selected memory backend busy (`WriteInProgress`,
  `EraseInProgress` or `IsWriteInProgress()` on the backend, its `Nvm` or its
  controller) sends it. A backend reports busy across emulated time only while
  an operation takes time, for example with `memory.flash_timing`; where
  operations are instantaneous, name a symbol. Queueing the busy-polled form
  on a backend that exposes no busy state is refused.
  `stimulus.observe_memory_operation()` lets a setup script report an
  operation it detects by other means. A `during_operation` frame is released
  only by its operation: a response to the frame before it (the `response`
  handoff of an exchange) does not send it. A symbol hit shows that the CPU
  reached that routine, not that the hardware was busy at that instant; the
  busy-polled form reads the busy state itself.

The scheduler gate, `not_before_tick` and `require_previous_reset_kind` apply
in every mode, whichever hook releases the frame. The reset requirement is
checked when a frame is released, so it also holds for a frame queued behind
one already sent and for a frame the producer of the frame before it queues:
such a frame is cancelled (`reset_cancelled`) before its producer runs or a
byte is written, and the frames behind it go on. When a `during_operation`
frame is skipped or cancelled at its operation, the hook of the next frame's
`operation_symbol` is installed as it is after a frame is sent. With
`back_to_back` or `during_operation`, several frames of one FIFO can await
their responses together; each response then completes at most one of them,
the oldest whose `response_predicate` does not return `None`. With
`skip_echo`, a response that repeats one of the waiting frames is dropped as
that frame's echo and is not offered to the others. The same keys
are accepted by `stimulus.queue_exchange(...)` (for every step, or on one
request given as a mapping) and by `stimulus_frames` entries. A step mapping
overrides each key on its own: a step may change `operation_symbol` or
`after_operations` under the exchange's `during_operation`, and a step that
sets another `delivery` does not inherit the exchange's operation keys.

```yaml
stimulus_frames:
  - peripheral: sysbus.uart0
    frames: ["write"]
    idle_symbol: line_idle
  - peripheral: sysbus.uart0
    frames: ["read"]
    idle_symbol: line_idle
    delivery: during_operation
    operation_symbol: nvm_program_word
    after_operations: 2
```

A delivery event of such a frame records `delivery`, and for
`during_operation` an `operation` mapping with `source` (`symbol`, `busy` or
`observed`) and the symbol. A boot that queued at least one frame with a
non-default mode adds `delivery_modes` to its `stimulus_status` (in boot-cycle
records, report rows and `stimulus.status()`): the number of frames whose
bytes were sent by each release path,
`{"idle": 1, "back_to_back": 0, "during_operation": 1}`. A frame released by
idle pacing or a response handoff counts under `idle` whatever mode it was
queued with, and a frame whose callable sent nothing is not counted. A boot
without the key used idle pacing for every frame. A `during_operation` frame
whose operation never comes stays undelivered and fails `stimulus_completion`
like any other unsent frame. Beside `delivery_modes` the status records
`operation_sources`, the number of `during_operation` frames released by each
source (`symbol`, `busy`, `observed`); a row without boot-cycle records keeps
the status and not the events. A reproducer bundle reads the busy state from
the same objects, including the profile's separate controller, and runs the
platform's own operation timing; it does not apply `memory.flash_timing`, so
`export-repro` refuses a row in which a frame was released by the busy state
under that option. Only the row records that release. A `--reproduction`
block passed with its audit report is resolved to the report's row and judged
like `--point`; a block with no single row behind it (no report, no row for
it, or several) is refused when the profile sets `memory.flash_timing` and
declares a `during_operation` frame or runs a setup script or a boot-cycle
hook, either of which could queue one. A bundle's first boot uses the reset kind the report row recorded (the
power-loss cut unless the row says otherwise) for its RAM reset, its boot
role and `require_previous_reset_kind` alike.

Frame data may be a callable; it is evaluated immediately before delivery, so
the frame can use state learned from earlier responses. A callable may queue
further frames: it runs once, its own frame is sent first, and the frames it
queued follow in their own modes, also when they have no idle symbol and
queueing them pumps the FIFO at once. If a callable returns
`None` (or empty bytes under `skip_empty=True`), the frame is skipped cleanly
without leaving an unanswered `response_predicate` pending. Set
`require_previous_reset_kind="firmware_requested"` (or another reset kind) to
bind a frame to the transition that starts its target boot. A mismatch records
an intentional `reset_cancelled` event instead of delivering the frame, so the
unused frame does not fail `stimulus_completion`.

For request/response protocols over UART, `stimulus.uart_session(...)` and
`stimulus.queue_exchange(...)` provide a managed UART transport that handles
`CharReceived` listener attachment, reset/snapshot re-attachment
(`stimulus.on_snapshot_restore(...)`), RX buffer clearing, response deadlines
(`response_timeout_s`), and structured completion telemetry
(`stimulus.status()` / `stimulus.exchange_status()`, automatically exposed in
`probe_context`, cycle records, report rows, and standalone reproducer bundles).
Add the built-in `stimulus_completion` invariant or set
`stimulus: {require_completion: true}` to fail closed on clean setup phases and
control boots when exchanges do not complete, while emitting structured
`stimulus_incomplete` findings on judged faulted recovery boots. Both
`stimulus:` (or `fault_sweep.stimulus:`) and
`invariant_config.stimulus_completion:` support `require_stimulus_present` and
`require_exchanges` either globally or scoped via `scopes:` (or per-scope
mappings) across `clean_phases`, `control_cycle_0`, `control_repeat_cycles`,
`faulted_cycle_0`, and `faulted_repeat_cycles` (plus group shorthands
`control`, `faulted`, `cycle_0`, `repeat_cycles`, and `all`). When
`require_stimulus_present` or `require_exchanges` applies to a non-skipped boot
cycle, an omitted `stimulus_status` fails with `missing_stimulus_status` and a
missing or non-`"completed"` required exchange label fails with
`missing_required_exchange`.

The faulted outcome filters `only_on_success_boots` and `ignore_boot_outcomes`
exempt one physical boot per filtered cycle: the boot whose `stimulus_status`
that cycle record carries, identified by its `boot_index`. A logical cycle
number is never read as a boot index, because a firmware reset inside an
earlier cycle advances the boot index without advancing the cycle. Every other
boot is still checked from the row's `stimulus_status.by_boot`, so a rejected
or unanswered frame on a boot that reset before a filtered cycle is reported as
`stimulus_incomplete` with that `boot_index`. A filtered cycle whose record has
no `stimulus_status` (its boot queued no stimulus) exempts no boot.

`setup_script` accepts native Python `.py` modules in addition to `.resc`
scripts, with optional `setup_phases` and `setup_on_recovery` filters (either
as inline mapping fields `{script: ..., phases: [...], on_recovery: true}` or
sibling profile fields). Tardigrade automatically adds the script directory,
`REPRO_BUNDLE_DIR`, and `repo_root` to `sys.path` and traces transitive local
Python helpers during standalone reproducer export.

Storage writes through the supplied Python storage handles are checked by
readback during setup and boot-cycle hooks. A mismatch aborts
the run as an infrastructure error. Scripts that provision storage through
device commands, such as controller registers or serial transactions, must
check the resulting storage contents; register echo does not prove that a
program or erase completed.

Binary and ELF loads requested through those handles use monitor commands
and receive the same readback checks as the audit's image loads. The checked
handles accept whole-file binary loads at an address and ELF loads at physical
load addresses; additional loader parameters are rejected.
File paths containing spaces are passed to the monitor with escaped spaces.

**Setup-script notices.** Python setup scripts can call the runtime global
`record_notice(text)` without an import:

```python
record_notice("input not verified")
```

The call records informational text for the audit host. It works on calibration,
control, fault, follow-up, recovery, update-sequence and component boots, including
state evaluation when setup runs, trace replay and state search. Workers share
an audit transport directory; shard mergers deduplicate the resulting report
entries. State-search checkpoints preserve notices for resumed runs. A reused
calibration cache carries its recorded calibration notices and call counts into
the current audit even though it executes no replacement setup boot.

Each retained distinct text appears once on audit stderr as `NOTICE: "text"`
and in the top-level `notices` report field, independent of verdict. JSON
escaping keeps a multiline text on one output line. Texts are compared exactly,
without trimming or case folding, and ordered by Unicode code point. Notices
change no boot outcome, verdict, exit status or `summary.has_warnings` value.
That flag describes timeouts and audit-check warnings, rather than script
commentary. Rejudging preserves the recorded notices.

Text must be nonblank and at most 512 Unicode characters. Nontext values raise
`TypeError`; blank or oversized text raises `ValueError` in the script. An
exception in a native `.py` setup propagates out of execution and keeps the
existing boot/session failure handling. A `.resc` setup keeps Renode's monitor
include behavior: the monitor reports Python errors, and an include that returns
without throwing does not itself change the boot outcome. The report and printed
output retain the first 64 distinct texts in Unicode order across all producers. Each entry
records its number of recording calls; `notices.omitted_calls` counts calls
whose text is outside that set, including repeated omitted texts. This count
is intentionally a count of calls, not an estimate of distinct omitted texts.
A limit summary is printed when calls are omitted.

The call is available in both native `.py` setup globals and the shared monitor
Python environment used by `.resc` scripts. Callbacks created by setup scripts
can retain it and use the same transport. Python boot-cycle hooks, state probes
and standalone stimulus modules receive their own explicit environments and do
not receive this binding directly; a script that obtains it from the shared
monitor environment can use it fully during the audit. The audit-runtime binding
requires an audit transport and raises if it is unavailable. Exported standalone
reproducers define the same `record_notice(text)` API and validation, and print
each distinct text once as `NOTICE: "text"` in their own output. They have no
audit report in which to list notices. The 64-entry audit report cap does not
limit reproducer output.
A custom Robot suite must forward the internal `NOTICE_DIR` variable to the
monitor's `notice_dir` variable, as the bundled suite does; otherwise a call
raises rather than losing its text. A transport write failure also raises.
`NOTICE_DIR` is owned by the harness and is refused as a boundary campaign's
`setup_environment`; it cannot transport the candidate parameter.

Scripts can use `stimulus.cancel_pending(boot_index=None, reason="...", intentional=False, owner=None)` to cancel only
undelivered frames while retaining earlier events, boot observations, and
`once()` keys. Both `stimulus.queue_frame(..., owner=None)` and
`stimulus.queue_exchange(..., owner=None)` accept any hashable `owner` value
(recorded on each frame, in cancellation events, and in each `status()`
exchange entry, and preserved across snapshot save/restore). Passing `owner=`
to `cancel_pending()` withdraws only that owner's undelivered frames (across
all boots when `boot_index=None`, or on one boot when `boot_index` is set),
leaving frames queued by other scripts or hooks untouched. `stimulus.on_boot(callback, key=None)` invokes `callback(boot_index,
previous_reset_kind)` once after each physical boot completes; restoring a
snapshot of the same boot does not invoke it again. A `UartSession` routes each parsed line (including echoed commands or log lines
emitted before the reply) only to waiting frames queued on that session or
peripheral. A `response_predicate` receives each parsed response line and may
return `True` to complete the frame, `None` to ignore the line as unrelated
("not mine") and keep waiting, or `False` to record `response_rejected` and
cancel later frames for the same boot, idle symbol, and session, allowing a
refused sequence to terminate without leaving its FIFO blocked.

A device that echoes each command line before it answers sends that echo first,
and a matcher that compares for equality (`match_response=b"OK"`, `"OK"`, or
`lambda r: r == b"OK"`) returns false for it and rejects the response. Pass
`skip_echo=True` to `stimulus.queue_exchange(...)`, or set the session default
once with `stimulus.uart_session(..., skip_echo=True)`, to drop the echo
instead: for every frame the exchange sends, the first response equal to that
frame is recorded as an `echo_skipped` event and is not offered to the matcher.
The sent frame is compared as the session reports response lines, that is
without one trailing session `delimiter`; a session with an `rx_parser`
compares the sent bytes unchanged. At most one response is dropped per sent
frame, so a second copy of the command line is matched like any other
response. `skip_echo` is off by default; `skip_echo=False` on an exchange
overrides a session default, and a request given as a mapping may carry its
own `skip_echo`.

`stimulus.on_reset(callback, key=None)` invokes `callback(boot_index, reset_kind)` at
reset entry for the retiring boot, including firmware-requested, unsolicited,
and runtime-started between-cycle resets. It runs even while delivery is held,
before the next boot's frames or `on_boot` callback. Snapshot restoration does
not invoke it.

Both `stimulus.on_boot(callback, key=None)` and `stimulus.on_reset(callback, key=None)`
share the same registration, replacement, handle, and snapshot rules:

- Without `key` (or `key=None`), each call appends a registration that runs in
  registration order until the boot tree ends.
- With a non-`None` `key`, registering under a key that is already registered
  replaces that callback in place, keeping its original position in
  registration order and invalidating the earlier handle.
- Both methods return a `CallbackHandle` (with `.key` and `.remove()`); calling
  `handle.remove()` unregisters that registration (returning `True` once and
  `False` if already removed or replaced).
- Snapshot save and restore keep keyed registrations; replacements made in a
  discarded branch do not leak across restores.

For example, a helper shared by a setup script and a `boot_cycle_hook` can
tag its exchanges with `owner="batch"`, withdraw only its own earlier pending
exchanges across all boots before queueing replacements, and register its reset
handler under one `key` so repeated calls in the same boot tree never collide
with other scripts or accumulate duplicate handlers:

```python
def queue_batch(stimulus, uart, payload, read_back_boot=None):
    stimulus.cancel_pending(
        owner="batch",
        reason="superseded",
        intentional=True,
    )
    stimulus.queue_exchange(uart, [payload], label="send", owner="batch")
    if read_back_boot is not None:
        stimulus.queue_exchange(
            uart, [b"READ\n"], boot_index=read_back_boot, label="readback", owner="batch"
        )
    stimulus.on_reset(on_batch_reset, key="batch")
```

For callback-only registration:

```python
def register_request_reset_handler(stimulus, handler):
    """Install or replace the request-queue reset handler for this boot tree."""
    return stimulus.on_reset(handler, key="requests")
```

The configured firmware-reset symbol advances `stimulus.boot_index` even when
the firmware requests a reset from inside `RunFor`, and sets
`stimulus.previous_reset_kind` to `firmware_requested`. Reset completion is
observed from the machine even on platforms without `powerDomain`. If a
firmware reset affects only the CPU domain and raises no machine-reset event,
the runtime completes the pending transition when execution reaches the reset
handler entry. A delivery hold delays that completion until the hold is
released. Symbol resolution is retried after setup scripts run, so those
scripts may load the ELF that defines `firmware_reset_symbol`.
Response predicates match only frames delivered in the current boot. A reply
after reset cannot complete a request from the retired boot. A boot-cycle hook
runs before the machine reset, but frames it queues for the published next
cycle remain held until recovery setup, persistent-memory restoration, profile
setup, and boot-entry priming complete. The hold covers direct pumps and reset
generation changes during both ordinary and snapshot recovery, and a setup
exception releases the hold without delivering queued data. Snapshot loads
detach the old machine observer and firmware-reset symbol hooks before
replacement and resolve both again on the new machine. Every machine reset
advances an internal monotonic boot identity, including a follow-up reset after
firmware already reset within the prior cycle. Paced hooks are installed only
after the new or snapshot-restored CPU is active, so cached hook tokens never
refer to the outgoing machine. In a Python boot-cycle hook, `next_cycle_index`
remains the logical campaign cycle while `boot_index` is this monotonic physical
boot identity; pass `boot_index` to queued frames that set an explicit boot
target. A reset event without the configured firmware-request hook records a
`warm` previous-reset kind, rather than inheriting `firmware_requested` or
`power_on` from the prior boot. Repeated completion callbacks do not overwrite
an explicit reset kind, and a later ordinary transition consumes no stale kind.
Each logical cycle record drains all stimulus events since the preceding
record, including events on both sides of an in-cycle physical reset, and
records the half-open indices in `stimulus_event_bounds` (`start`, `end`).

Queues, reports, observed boot indexes, `stimulus.once()` keys, and setup-once
bookkeeping belong to one independent emulated machine boot tree. They are
cleared before each update-sequence phase, when a power-loss cut enters its
recovery phase, and before each recovery state-search boot. Thus
`stimulus.once()` and `setup_once_per_machine` mean once for that boot tree,
not once for the entire fault point or state-search dispatch.

Setup-script Python, including CPU-hook callbacks installed by that script, can
use `probe_memory.read_range(address, size)` or its `raw_read_range` alias.
These helpers read the selected persistent-memory peripheral directly. A custom
peripheral should expose side-effect-free `ReadBytesRaw(offset, count)`;
`ReadRawBytes` is accepted for compatibility, followed by `ReadBytes` for
peripherals whose ordinary byte read is already side-effect-free. The setup and
boot-cycle contexts both expose the prefixed and unprefixed helper names:
`read_range`/`raw_read_range`,
`uncorrectable_words`/`raw_uncorrectable_words`, and
`torn_words`/`raw_torn_words`. Monitor-thread code that intentionally needs a
non-NVM SystemBus read can use `bus_read_range(address, size)`; do not use that
helper from a CPU hook when the access must bypass CPU-visible faults.

Setup scripts, boot-cycle hooks, and exported standalone reproducer bundles also
expose two ELF symbol lookup helpers:

- `resolve_symbol(name) -> int` resolves `name` using the configured ELF sources
  (`symbols_elf`, then `bootloader.elf`) and returns its single address.
  Function addresses have the Thumb bit cleared. It raises a
  `ValueError` naming `name` if no match exists, or listing every matching
  address if `name` resolves ambiguously to multiple addresses.
- `resolve_symbols(pattern) -> list[int]` resolves an exact name or `fnmatch`
  glob pattern (such as `"handler_*"`) and returns the sorted list of unique
  matching addresses (or an empty list if none match).

```python
state_addr = resolve_symbol("verify_state")
stimulus.queue_frame(
    port,
    frame,
    idle_symbol="idle_hook",
    line_idle=lambda: bus_read_range(state_addr + 8, 1)[0] != 0,
)
```

A hook script is a Python file with a `run(monitor)` function (or raw top-level statements executed in the hook namespace). Both `context["boot_role"]` (and top-level `boot_role`, `boot_phase`, `boot_generation`, `boot_source`, `is_computed_source`, `is_live_injection`, `preceding_cut`, `preceding_cuts`, `boot_reset_kind`, `boot_cycle`) and the Renode monitor variables (`$boot_phase`, `$boot_generation`, `$boot_source`, `$boot_reset_kind`, `$boot_cycle`, etc.) are populated before the hook executes:

```python
def run(monitor):
    # Simulate app confirming the new image by writing to otadata
    monitor.Parse("sysbus WriteDoubleWord 0x000F8000 0x00000002")
```

## Write-order constraints

Assert that calibration writes happen in the correct order -- e.g., inactive replica updated before active:

```yaml
write_order_constraints:
  - first: { start: 0x00080100, size: 0x20 }
    then: { start: 0x00080000, size: 0x20 }
    label: "inactive replica before active"
```

Checked against the calibration write trace. Violations are reported before the sweep starts.

#### Bidirectional constraints

For dual-replica metadata where the active/inactive role alternates (e.g., based on sequence numbers), use `bidirectional: true`. The constraint passes if either region is fully written before the other starts. It only violates when writes to both regions are interleaved:

```yaml
write_order_constraints:
  - first: { start: 0x00080000, size: 0x20 }
    then: { start: 0x00080100, size: 0x20 }
    bidirectional: true
    label: "replicas must not interleave"
```

## State probes and semantic assertions

### State probes

A state probe is a Python script that reads NVM after each fault point and exports structured state. This enables semantic assertions and invariants that go beyond boot/no-boot.

```yaml
state_probe:
  script: targets/nxboot/probe.py
  config:
    layout:
      metadata_base: 0x10070000
      record_size: 32
```

The probe script must define `collect_state(bus, context) -> dict` or `probe(monitor) -> dict` (and optionally `describe_ranges(context) -> list[dict]` for failure explanations). At every probe stage (`"fault_snapshot"`, `"boot_cycle"`, `"post_boot"`, `"update_phase_post_boot"`, and offline `describe_ranges`), `context["boot_role"]` (along with `context["boot_phase"]`, `context["boot_generation"]`, `context["boot_source"]`, `context["is_computed_source"]`, `context["is_live_injection"]`, `context["preceding_cut"]`, `context["preceding_cuts"]`, and `context["reset_kind"]`, plus the matching probe module globals) describes the active boot's role. The returned state is available to assertions and invariants as `nvm_state`.

`state_probe.config` is an optional JSON-compatible mapping. `collect_state`
receives it as `context["config"]` in both a normal sweep and a standalone
reproduction bundle, and `describe_ranges` receives the same mapping during
live, debug, and saved-report explanations. The audit report records the
resolved mapping so later report rendering does not depend on a changed
profile. A `describe_ranges` exception is retained as `probe_ranges_error` in
the failure explanation.

`describe_ranges` entries name persistent address ranges with `name`, `start`, and `size` or `end`. Ranges may overlap; a differing span is reported with every range that contains it. See [Failure explanations](failure-explanations.md).

### Semantic assertions

Path-based expectations over the probe output:

```yaml
semantic_assertions:
  control: # checked on the control run (no fault)
    semantic_state.roles.primary_confirmed: false
    semantic_state.roles.recovery_valid: true
    multi_boot_analysis.final_outcome: success
  faulted:
    allowed_keys_under:
      semantic_state.records: ["header", "entries", "crc"]
```

A point fails if any assertion doesn't match, even if the device booted. An
absent path (including an out-of-range list index or missing `state_probe`
output) fails closed with `semantic_observation_failures`: on a non-timed-out
faulted row this records the `semantic_observation` issue reason and counts as
an issue point in `issue_points` and `security_aggregate` (causing a clean
audit to `FAIL`); in `control` scope it records the same issue reason on the
control row, sets `effective_outcome: checks_failed` and
`summary.runtime_sweep.control.issue_count`, and makes the report verdict
`FAIL — control checks failed`, exactly as a control assertion mismatch does
(`security_aggregate.status` is not `CLEAN`, and `tardigrade report --rejudge`
reaches the same verdict). In addition to exact dotted-path equality,
`allowed_keys_under` (and its `forbidden_prefix_except` alias) enforces
prefix-scoped key whitelists across `control`, `faulted`, `all_cycles`,
`clean_phases`, and named phases so unexpected keys appearing beneath a
semantic subtree fail closed. When `all_cycles` is configured with
`fault_sweep.boot_cycles >= 2` (or an explicit `all_cycles.min_cycles >= 2`),
`boot_cycles` must contain distinct records covering every cycle `0..N-1`;
missing, empty, truncated, malformed, or duplicate cycle records fail closed
with `semantic_observation_failures` rather than falling back to top-level
state.

## Invariants

### Built-in invariants

Tardigrade ships named postcondition invariants. Enable them by name:

```yaml
invariants:
  - at_least_one_bootable # single fault can't brick both slots
  - boot_matches_metadata # boot slot matches what metadata says
  - metadata_single_fault_consistency # at least one metadata replica survives
  - slot_integrity # booted slot has valid ARM vectors
  - multi_boot_converges # repeated boots settle to a stable state
  - successful_rollback # rollback completes by expected cycle
  - metadata_seq_monotonic # sequence numbers don't regress
  - slot_hash_consistent # recorded hash matches actual image
  - rollback_version_bounded # anti-rollback floor doesn't spike
  - no_unauthorized_state_promotion # no testing-to-accepted without trial boot
  - boot_registers_match # captured registers match expected values
  - boot_target_matches_metadata # boot slot matches metadata active slot
  - last_known_good_preserved # at least one slot has a valid image
  - no_oob_writes # no writes outside normalized durable ownership ranges
  - zephyr_fcb_durability # Zephyr FCB and settings-on-FCB power-loss durability oracle
```

Additional built-in invariants require their matching configuration block under
`invariant_config` when listed explicitly in `invariants:` (listing them
without their configuration is refused at profile load):

- `atomic_state_groups`: jointly committed persistent state is all-before or all-after
- `reference_state_atomicity`: derive atomic boundaries from live probe states
- `monotonic_state_fields`: configured numeric persistent state does not regress
- `state_relations`: cross-component compatibility rules
- `success_implies_effect`: successful API return has its durable effect
- `transaction_state_isolation`: reset/cancel phases clear security metadata between transactions
- `persistent_state_fail_closed`: failed state reads cannot write or accept

Use `invariants: [strict]` to enable all standalone built-in invariants plus
any configured contract blocks present under `invariant_config`.

For a transition that commits several durable objects, declare each member's
stable value before and after the transition:

```yaml
invariants:
  - atomic_state_groups
invariant_config:
  atomic_state_groups:
    - name: joint_component_commit
      members:
        - path: components.controller.commit_state
          before: unset
          after: set
        - path: components.worker.commit_state
          before: unset
          after: set
```

At the observation boundary after fault handling or recovery, all members may
remain at their `before` values or all may reach their `after` values. Any
mixture is reported as an interrupted durable commit. The contract is explicit
so independently updatable components are not treated as an atomic group
accidentally.

When literal values vary by build or run, `reference_state_atomicity` derives
them from the campaign itself. It uses the semantic state at the end of the
last `update_sequence` phase without fault injection as `before`, and the
clean control's final semantic state as `after`. Every leaf path present in
those references is checked automatically:

<!-- docs-test: context=update_sequence_phases -->
```yaml
invariants: [reference_state_atomicity]
invariant_config:
  reference_state_atomicity:
    must_change:
      - records.index
      - records.generation
      - records.checksum
    ignore: [diagnostics]
    tolerated:
      counters.retries: [1, 2]
    tolerated_states:
      - records.index: $after
        records.generation: $before
        records.checksum: $before
    finding_code: RECORD_LOSS
    finding_codes:
      rewritten: REWRITTEN_RECORD_INVALID
      untouched: UNTOUCHED_RECORD_LOST
    accept:
      records.generation: written
    verify_only:
      records.payload:
        check: records.checksum_status
        category: rewritten
        valid_values: [valid, recreated]
    check_names:
      untouched: preserved_items_intact
      rewritten_cut: updated_item_atomic
      rewritten_repeat: repeat_update_completes
    extra_path_categories:
      "records.*_error": rewritten
    forbidden_reference_paths:
      - "config.*_error"
    repeat:
      log.entries: append_only
      queue.pending:
        mode: append_once
        delta_len: 1
      faults.last: any
    first_boot_fault:
      skip_untouched: true
      fault_record_paths: [crash_log]
      fault_record_patterns:
        crash_log: "^fault:"
    failed_boots:
      check_untouched: true
      paths: [counters]
    control:
      require_initial_cycle_change: true
      cycle_states:
        - cycle: 0
          state:
            records.index: 1
      baseline:
        - phase: setup
          state:
            ready: true
        - phase: prepare
          state:
            armed: true
      clean_state:
        crash_log: ""
      fault_site:
        phase: expected_fault
        outcomes: [hard_fault]
        address_path: crash.stacked_pc
        address_pattern: "pc=(0x[0-9a-fA-F]+)"
        ranges:
          - {start: 0x08012000, end: 0x080120ff}
```

On the first judged boot after the cut, paths unchanged by the control must
retain their `before` value. Changed paths must be coherently all `before` or
all `after`. `tolerated` accepts additional values for individual paths;
`tolerated_states` declares an intentional coherent mixture and must name
every changed path, using `$before`, `$after`, or a literal value. An `ignore`
entry excludes that path and its descendants.

`verify_only` maps a mutable container to an integrity leaf (in mapping or list
form). Its compact form maps the container directly to a boolean leaf that must
remain `true`. The structured form names `check`, can classify its failures as
`rewritten` or `untouched`, and can apply direct leaf predicates
(`valid_values`, `invalid_values`, `valid_pattern`) without requiring a separate
boolean check leaf. Descendant values may
change without being compared literally, while the integrity leaf must match a
valid value on cut and repeat boots. A value listed under top-level `tolerated`
is accepted only on the cut boot; repeats still require a valid value. The
verification leaf cannot be ignored or covered by a non-exact repeat rule.

Every subsequent judged boot is a repeat: changed paths must equal `after`,
and unchanged paths must equal their common reference value. A `must_change`
path that did not change in the clean control is an invariant evaluation
error, as are missing phase records, probe states, or paths. Violations report
the path plus its `before`, `after`, and actual values. A profile that lists
`reference_state_atomicity` under `invariants` must also have an
`invariant_config.reference_state_atomicity` mapping: the profile loader
rejects the listing without one. An empty mapping (`{}`) judges every probed
leaf with the default rules above.

`finding_code` replaces the default `REFERENCE_STATE_ATOMICITY_VIOLATION`
code used by known-finding classification. Under `repeat`, `exact` keeps the
default comparison, `append_only` accepts a list with the reference list as
its prefix, and `any` records but does not judge repeat values. `append_once` models a non-idempotent append performed once per boot. It accepts
either the string `"append_once"` or a structured mapping supporting:

- `delta_len` (alias `expected_delta_len`): constrains the per-cycle appended
  element count so doubled or truncated control deltas fail closed.
- `expected_delta` / `expected_cycle_deltas`: verifies appended content (not
  only length) on control and repeat cycles.
- `compare_fields` or `ignore_fields` (mutually exclusive): compares newly
  appended list-of-mapping elements by selected fields across control, cut, and
  repeat cycles while **continuing to enforce whole-element exact equality on
  already-persisted prefix elements** (so bit flips in ignored raw fields of
  earlier persisted entries still raise rewritten violations).

`append_once` derives `delta` from the clean control. The control's `after`
list must equal `before` followed by one copy of `delta` for each boot cycle
the control ran (`before + delta * N`), and `delta` is the appended items
split by that cycle count. Unless `expected_delta` or `expected_cycle_deltas`
states the delta, the control must run at least two boot cycles
(`fault_sweep.boot_cycles: 2` or more). Faulted rows are judged with the cycle
count of their control, also when a faulted row itself ran fewer cycles. The
cut boot may leave either `before` or `before + delta`. The first
repeat must then contain respectively one or two copies of `delta`; later
repeats must add exactly one more copy each. When the cut boot itself produces an unexpected list (rather
than an unreadable non-list state), repeat cycles are judged against the actual
list left at the cut: if the repeat preserves every cut-stage prefix item
(whole-element exact) and appends the expected delta, only the cut-stage
violation is reported; if the repeat rewrites or truncates any cut-stage prefix
item, an additional repeat-stage violation is emitted with
`phase: "rewritten_after_unexpected_cut"` naming `rewritten_positions`,
`rewritten_items`, `cut_actual`, and `description`. When the cut boot itself was
unreadable (non-list), the cut violation is reported on its own and repeat
cycles accept either progression consistent with 0 or 1 cut-cycle applications
(`before + delta * cycle_index` or `before + delta * (1 + cycle_index)`,
remaining consistent across subsequent repeat cycles). A malformed control
reference or a wrong, missing, duplicated, or reordered delta fails closed.
Rules apply to the named path and its descendants.

`first_boot_fault` is opt-in handling for a failed cut boot followed by a
successful repeat. `skip_untouched` avoids requiring unreadable unchanged
leaves and transient extra leaves classified as `untouched` from the failed
first cycle, but does not skip a `verify_only` leaf or extra leaf classified as
`rewritten`; repeat cycles still verify every path and extra leaf against the
clean reference. Each `fault_record_paths` leaf may stay at its clean reference
value or take a cycle-0 fault record and preserve that exact value on every
successful repeat. Optional `fault_record_patterns` maps those paths to regular
expressions, rejecting non-string or unrelated modified records before granting
the cycle-0/cycle-1 exception. Pattern keys must also appear in
`fault_record_paths`. The path must be a tracked leaf left unchanged by the
clean control. A successful first boot does not activate these exceptions.
Runner infrastructure failures and timeouts never activate them either.

A row whose final boot is not `success` is not judged by default: the paths
the control rewrote have no settled value until a boot succeeds.
`failed_boots: {check_untouched: true}` keeps judging the untouched part of
the reference on such a row, on every boot cycle it recorded, whatever each
cycle's outcome. Untouched has the meaning it has on a successful row: a
tracked leaf whose `before` and `after` references are equal, a `verify_only`
integrity leaf whose category is `untouched`, and an unexpected leaf that
`extra_path_categories` does not classify as `rewritten`. The set therefore
comes from the clean control running the same operation, not from the write
addresses of the interrupted operation or from a list of memory regions: a
store may move a record it did not change, which alters bytes but not the
probed value, and the probe is what maps storage to paths. Each untouched leaf
must be present and hold its reference value. The exceptions follow each
boot's own stage and outcome, as on a successful row. A `repeat` rule of `any`
or `append_only` applies from the first repeat boot and not to the cut boot. A
`verify_only` leaf must satisfy its predicate, and a `tolerated` value is
accepted on the cut boot only. A `first_boot_fault.fault_record_paths` leaf
may take a fault record on a boot that itself failed (not on a boot that
succeeded, timed out or hit a runner infrastructure failure), and later boots
may keep that exact value. Rewritten paths, `tolerated_states` and `repeat`
progression are not evaluated. A follow-up boot that never started because the
point's budget ran out is not judged. A boot that ran without returning probe
state is listed in `failed_boots.unobserved_cycles` when another boot of the
row has a violation, and is an invariant evaluation error when none has. A
leaf the probe did not return is reported with phase
`missing`, so the probe has to read these paths from persistent memory instead
of asking the firmware; `paths` (dotted prefixes or shell-style patterns)
limits the check to the leaves a failed boot can still expose, and a pattern
that matches no untouched reference leaf is an invariant evaluation error.
A cycle record marked `infrastructure_error` is skipped, as is a row marked
so. Violations use stage `cut` for cycle `0` and `repeat` for later cycles,
carry `cycle` and `boot_outcome`, take the `untouched` finding code and check
name, and record the judged cycles and checked paths under
`details.failed_boots`. The option changes nothing on a row whose final boot
succeeds.

The optional `control` mapping makes reference construction fail closed.
`baseline` accepts one phase assertion or a list of assertions for distinct
update-sequence phases. `clean_state` checks every non-fault setup phase
(excluding a phase declared as `fault_site.phase`), every reported control boot
cycle, and the control's final semantic state. `control.baseline`,
`control.cycle_states`, and `control.clean_state` support field-masked and
predicate matching on structured mapping and list-of-mapping leaves — omitting
unasserted keys, declaring explicit `ignore_fields` masks, or using per-field
predicates (`$any`, `$ignore`, `$pattern`, `$in`, `$not_in`) — while cross-cut
comparisons remain exact across the full leaf. Fault rows also validate declared
`baseline` entries, clean-phase `clean_state` entries, and
`forbidden_reference_paths` against their own `update_sequence.phase_records`
even when the final recovery boot outcome is not `"success"` (only post-fault
boot-cycle comparisons are skipped when the final recovery boot fails, and
`failed_boots.check_untouched` keeps the untouched ones).
`fault_site` checks an optional
named phase (including the fault-injection phase) or the top-level control row
for an allowed outcome and an inclusive address range (`{start, end}` or
symbolic `{symbol}` / `{file, line}` resolved via ELF/DWARF source locations). By default it uses
runtime fault-site telemetry (preferring the captured fault-entry PC over the
stop PC); `address_path` instead selects an authoritative dotted leaf from that
record's semantic state, such as a stacked exception PC saved by firmware, and
optional `address_pattern` extracts an address from a string leaf using a regex
with at most one capture group. Missing, duplicate, malformed, out-of-range, or
mismatched evidence becomes an invariant evaluation error. The fault phase
record retains its outcome, runtime address, optional fault PC, and semantic
probe state. State expectations must contain at least one scalar leaf and
comparisons are type-sensitive. Fault addresses and range endpoints must be
unsigned 32-bit values, so sentinel values such as `-1` are rejected.

Control rows also validate the ordinary reference contract before any fault
points run: reference key consistency, `must_change`, `verify_only`, and
`append_once` errors fail the campaign even if every faulted boot later fails.
On multi-cycle control rows, every earlier boot cycle (`boot_cycles[:-1]`) is
also validated for untouched path preservation, absence of unexpected or
forbidden leaves, `verify_only` integrity, coherent non-append changed paths
(all `before` or all `after`), and per-cycle `append_once` progression
(`before + delta * (k + 1)`). Set `control.require_initial_cycle_change: true`
to require earlier control cycles on an idempotent rewrite to already equal
`after` (rejecting a missed cycle-0 write left at `before`), and/or declare
`control.cycle_states` (`[{cycle: 0, state: {...}}]`) to assert explicit
per-cycle values on control boot cycles.
`forbidden_reference_paths` is a list of dotted prefixes or shell-style
patterns; a matching leaf in either clean reference is rejected even when its
value is false or null.

`finding_codes` can classify violations according to whether the clean
control rewrote the path or left it untouched. Its optional `rewritten` and
`untouched` values override `finding_code` for the applicable violation, and
all applied codes are exposed to known-finding matching. Each violation also
records the code selected for its path.

`check_names` optionally preserves separate failed-check identities for
`untouched`, `rewritten_cut`, and `rewritten_repeat` failures. When more than
one class fails in a row, each configured name is emitted as its own invariant
violation with that class's singular finding code, while the plural
`finding_codes` union remains on each record for compatibility. Exact
failed-check matchers, repro bundles, and corpus signatures therefore retain
both identities. If several classes intentionally share one check name, its
singular finding remains unset rather than choosing an ambiguous code.
Unconfigured classes retain the `reference_state_atomicity` name.

Unexpected probe leaves default to `untouched`. `extra_path_categories` can
attribute them explicitly with either a dotted-path prefix or a shell-style
pattern. The most-specific matching rule wins; rewritten extras are reported
through `written_path_values` and use the rewritten finding code and check
name.

For a rewritten leaf whose value varies from run to run, `accept` may set the
path to `written`. The invariant then reads that path from the faulted run's
own update-sequence phase record and accepts it as the run-specific new value,
alongside the observed `before` and clean-control `after` values. Cut and
repeat observations record both `accept: written` and the compared `written`
value. The path must be a tracked leaf changed by the clean control, and the
faulted phase record must contain it; missing evidence is an invariant
evaluation error.

For numeric policy state such as a policy epoch or credential epoch, require
the value to remain nondecreasing across a fault/recovery boundary. Configure
one or more nested state paths:

```yaml
invariants:
  - monotonic_state_fields
invariant_config:
  monotonic_state_fields:
    direction: nondecreasing
    paths:
      - policy.policy_epoch
      - policy.credential_epoch
```

The paths are read from both the control run's `pre_state` and the fault
result's `nvm_state`. A decrease is reported with the path and before/after
values. Missing paths, non-numeric values, and malformed configuration fail
closed as invariant evaluation errors. Control runs are skipped.

For compatibility requirements spanning multiple state fields or components,
use `state_relations`. Operands either point to a path in the control (`pre`)
or observed (`post`) state, or contain a literal `value`:

```yaml
invariants: [state_relations]
invariant_config:
  state_relations:
    - name: controller_and_worker_generation_match
      compare:
        left: {source: post, path: components.controller.generation}
        op: eq
        right: {source: post, path: components.worker.generation}

    - name: approved_component_pairs
      when:
        left: {source: post, path: update.activated}
        op: eq
        right: {value: true}
      allowed_tuples:
        fields:
          - {source: post, path: components.controller.generation}
          - {source: post, path: components.worker.generation}
        values:
          - [1, 4]
          - [2, 5]
```

Supported operators are `eq`, `ne`, `lt`, `le`, `gt`, and `ge`. Ordering uses
the same strict numeric conversion as `monotonic_state_fields`; equality keeps
string and boolean types distinct. `allowed_tuples` needs at least two fields,
one tuple, and no duplicate tuples. Every operand must contain exactly one of
`path` or `value`; paths require `source: pre` or `source: post`, while literal
values must not include a source. Missing paths and incompatible observed types
are evaluation errors. Relations run for clean controls and faulted results;
`when` skips a relation when its condition is false.

Every violated relation is reported, one `invariant_violations` entry each, in
declaration order. Relations are evaluated up to the first evaluation error: an
error before any violation is reported as the evaluation error, and an error
after one leaves the violations found so far.

In a `multi_component` report, each combined result includes every component's
observed semantic state and the aggregate relation finding includes component
identifiers, resolved values, the expected rule, and the control/faulted run
phase. A compatibility violation is emitted as the security finding
`STATE_RELATION_VIOLATION`, even when all components boot successfully.

#### Cross-transaction state isolation

Use `transaction_state_isolation` with an `update_sequence` when a cancelled
or cleaned transaction must not leave security metadata available to the next
transaction. The runner retains the semantic state observed after each phase;
the invariant requires the named paths to be cleared at every reset phase and
rejects a later transaction that reuses the earlier value:

```yaml
invariants: [transaction_state_isolation]
invariant_config:
  transaction_state_isolation:
    paths: [security.header, security.authorization]
    reset_phases: [cancel]
update_sequence:
  - name: transaction_a
    fault_injection: false
    success_criteria:
      vtor_in_slot: exec
      expected_image: exec
  - name: cancel
    fault_injection: false
    success_criteria:
      vtor_in_slot: exec
      expected_image: exec
  - name: transaction_b
    fault_injection: true
```

The `cancel` phase can omit the fields (or report `null`, `false`, `0`, or an
empty string) to represent cleared state. If transaction B omits a field or
uses a new value, the check passes; reusing A's value emits
`TRANSACTION_STATE_LEAK`. Missing phase state telemetry is an evaluation error,
so an uninstrumented lifecycle cannot silently pass.

#### Failed persistent-state reads must fail closed

For a security-sensitive persistent-state operation, have `state_probe`
return target-neutral telemetry under `persistent_state_operations` and
enable the generic invariant with an empty configuration block:

```yaml
invariants:
  - persistent_state_fail_closed
invariant_config:
  persistent_state_fail_closed: {}
```

Each operation record must include `operation` (a non-empty identifier),
`read_ok` (boolean), `write_count` (non-negative integer), and `outcome`. The
outcome must be one of `aborted`, `error`, `failed`, `none`, `rejected`,
`accepted`, `booted`, `committed`, or `success`. After `read_ok: false`, the
operation must have `write_count: 0` and a non-accepted outcome. Any write,
accepted/committed/booted/success operation outcome, or successful global boot
is reported as
`PERSISTENT_STATE_FAIL_CLOSED`. Missing or malformed telemetry is an
evaluation error, so infrastructure gaps cannot be promoted into a finding.
The probe must derive these fields from target instrumentation or observed
runtime evidence; merely restating expected behavior does not qualify a
campaign.

The minimal synthetic vulnerable/fixed records are in
[`examples/persistent_state_fail_closed/`](../examples/persistent_state_fail_closed/).

### Custom invariant providers

For target-specific checks, write an invariant provider module:

```python
# targets/my_bootloader/invariants.py
from invariants import InvariantViolation

def check_my_custom_property(result, **_):
    nvm = result.nvm_state
    if not isinstance(nvm, dict):
        return
    if nvm.get("some_flag") == "bad_value":
        raise InvariantViolation(
            invariant_name="my_custom_property",
            description="Flag was corrupted by fault",
            result=result,
            details={"some_flag": nvm.get("some_flag")},
        )

def register_invariants():
    return {
        "my_custom_property": check_my_custom_property,
    }
```

Reference it from the profile:

```yaml
invariant_providers:
  - targets/my_bootloader/invariants.py
invariants:
  - my_custom_property
  - at_least_one_bootable
```

The module must define either `register_invariants()` returning a `{name: callable}` dict, or a module-level `INVARIANTS` dict.

#### Custom invariant evidence in standalone reproducer bundles

When a standalone reproducer bundle runs `verify_bundle()` (`checks/scripts/repro_bundle_checks.py`), each `InvariantViolation` is compared against the recorded report row by both **identity** and **observed evidence**:

- **Identity:** `(name, finding_code)` plus any scalar string/integer values under `details` keys `relation`, `group`, `field`, `path`, `slot`, or `check`.
- **Observed evidence (first matching rule wins):**
  1. `details["after_cut"]` and/or `details["after_repeat"]` (lists of per-stage findings, matching `reference_state_atomicity`).
  2. `details["evidence"]` or `details["observed"]` — recommended when your invariant also attaches ancillary diagnostic fields (timings, log excerpts, etc.) that should not participate in bundle matching. When `details["evidence"]` (or `details["observed"]`) is present, only that value is compared.
  3. Otherwise, for custom invariants, **all remaining non-metadata, non-volatile keys** in `details` are normalized and compared (excluding `finding`, `finding_code`, `finding_codes`, promoted scalar identity fields, and volatile/fault-identity telemetry keys `fault_at`, `fault_type`, `fault_address`, `fault_sequence`, `operation_kind`, `wall_time_s`, `elapsed_s`, `duration_s`, `timestamp`, and `raw_log`).

Evidence normalization sorts mapping keys recursively and compares top-level `evidence` / `after_cut` / `after_repeat` lists and any list-of-mappings order-insensitively, while preserving element order on ordered scalar lists. If replay raises the same `(name, finding_code)` with different evidence (for example, failing on cycle 1 instead of cycle 0 or with a different reason), `compare_failures()` reports it under `changed` and `verify_bundle()` sets `matches_report: false` and exits non-zero.

## Expect block

The `expect` block tells the self-test harness whether this profile _should_ find issues:

```yaml
expect:
  should_find_issues: false # resilient bootloader: expect no bricks
  mode: regression # strict expectation; use exploratory for a hunt
  control_outcome: success # expected outcome for both the clean control boot and every faulted point
```

`expect.control_outcome` is both the expected outcome of the clean control boot and the expected outcome every faulted point is compared against: a faulted point whose effective outcome differs from `control_outcome` records a `boot_outcome` issue, including a faulted point that boots `success` when `control_outcome` is `wrong_image`. For known-vulnerable code (differential testing), set `should_find_issues: true`. The self-test fails if the sweep doesn't find issues. Set `mode: exploratory` (or its `hunt` alias) for an explicit exploratory campaign where a complete zero-finding sweep is successful; findings remain useful evidence. Reports serialize both spellings as `exploratory`. The default `regression` mode preserves the strict requirement for profiles that genuinely require findings.

Both PR #2214 swap-offset pairs (`mcuboot_pr2214_offset_{broken,fixed}` on
nRF52840 sector+1 and `mcuboot_pr2214_offset_geom_{broken,fixed}` on STM32F429
mirrored-bank geometry) use the default strict `regression` mode, set
`bootloader.algorithm: swap-offset`, and run in `scripts/self_test.py` via
`scripts/self_test_runtime_manifest.json`. On both layouts, the secondary slot
has one more erase sector than the primary (`0x75000`/`0x76000` with
`swap_size = 0x74000` on nRF52840; `0x18000`/`0x38000` with `swap_size = 0x8000`
on STM32F429), so the broken `429e2fea` control boot aborts with `wrong_image`
and stays on the old image while the fixed `90fd59d2` control boot swaps and
boots the staged image. `skip_self_test` controls discovery; `expect.mode`
explicitly permits a complete zero-finding exploratory run when desired, and
neither setting turns incomplete or failed control evidence into a pass. See
[mcuboot-pr2214-swap-offset.md](mcuboot-pr2214-swap-offset.md) for the layout
and image-size derivation, and
[`docs/mcuboot-differentials.md`](mcuboot-differentials.md) for the removed
PR2205 and PR2206 scratch differential pairs.

### Control-only issues

Some bugs manifest in the control path (unfaulted boot) rather than under fault injection. For example, MCUboot PR #2199's stuck-revert bug produces `wrong_image` on the control boot itself, with zero fault-induced issue points. Use `allow_control_only_issues` to tell tardigrade that a broken control outcome counts as a valid finding:

```yaml
expect:
  should_find_issues: true
  control_outcome: wrong_image
  allow_control_only_issues: true
```

When `allow_control_only_issues: true` and the control boot matches `control_outcome`, tardigrade treats the profile as having found issues even if the fault sweep itself produces no additional issue points — subject to the clean-verdict calibration coverage gate (unless the campaign is intentionally control-only) and concrete control-finding evidence. When `control_outcome` is a failure outcome (such as `wrong_image`, `hard_fault`, or `previous_image`), matching that outcome is itself the control finding. When `control_outcome` is `success`, `allow_control_only_issues: true` does not pass a completely clean control: it requires a control finding (`control.issue_count > 0`, failed control checks, control finding codes, or passing `semantic_assertions.control` assertions such as a state-probe check). Without this flag, a sweep with zero fault-induced issues would fail the `should_find_issues: true` assertion.

Additional `expect` controls:

- Keys enforced by both `tardigrade audit` and `scripts/self_test.py`: `should_find_issues`, `mode`, `control_outcome`, `allow_control_only_issues`, `required_issue_reasons` (exact `issue_reasons` keys required when `should_find_issues: true`, counted over the issue points that are not ignored), `ignored_issue_fault_types` (fault types excluded from verdict gating, named as in `fault_sweep.fault_types`; a result row whose type carries an address or parameter suffix, such as `i:0x8000` for `instruction_skip`, matches by its base type; ignored counts are reported on `PASS` and recorded in `summary.runtime_sweep.ignored_issue_points`, and every count in the verdict line, including bricks, the issue breakdown and security bypasses, is taken over the remaining points), `findings_per_mode`, `points`, and `allow_followup_timeout` (boolean, default `false`; also accepted under `fault_sweep.allow_followup_timeout`, permitting unresolved follow-up cycle timeouts instead of failing closed with `error_kind: "followup_timeout"`).
- Keys enforced by `scripts/self_test.py` only (ignored by `tardigrade audit` verdicts): `allow_semantic_only_issues` and `brick_rate_min`.

For a profile that expects findings, the self-test can accept audit exit
status 1 if the control, coverage and findings pass its checks. A failed
`expect.points` or `expect.findings_per_mode` assertion always fails the
self-test, even if another cut produces an expected brick. The self-test
reports the exact audit message from
`summary.runtime_sweep.expected_points_error` or
`summary.runtime_sweep.per_mode_findings_error`.

## Advanced features

### Targeted fault distribution and timed TOCTOU bit corruption

- `fault_sweep.fault_distribution`: optional mapping (`mode: uniform | clustered`, `cluster_sectors: [start, end]` or `cluster_start`/`cluster_end`, `flip_probability_in_cluster`, `flip_probability_outside`, `seed`) for weighting probabilistic bit-flip distributions toward specific flash sectors.
- `fault_sweep.timed_bit_corruption_config`: optional `{pairs: [{trigger, corrupt_address, ...}]}` list for modeling TOCTOU read-after-verify corruption where hitting `trigger` arms a read-fault at `corrupt_address`.

### Metadata fault injection

Inject faults during the pre-boot metadata/setup writes (before the main firmware runs):

```yaml
fault_sweep:
  metadata_fault:
    enabled: true
    fault_types: [power_loss]
metadata_fault_regions:
  - { name: trailer_a, slot: exec, offset: 0x75FF0, size: 16 }
  - { name: trailer_b, slot: staging, offset: 0x75FF0, size: 16 }
```

### Phase 2 and hook faults

Single cuts, live pairs, explicit chains, cascades and multi-fault stages
capture the snapshot the storage model froze at each fired program or erase
power cut and restore it before the recovery boot. Guest stores that execute
after the cut do not enter that state. A fired cut without a frozen snapshot
is an infrastructure error for that point, identifying the backend and cut.
Frozen uncorrectable-word marks are authoritative even when the table is empty.
An armed cut that does not fire uses the current boot's state; faults that let
the boot continue use its completed persistent state. Computed state search
reconstructs the same fault boundary from the recorded operations.

Inject faults during the recovery boot's own writes, or during between-boot hook writes:

```yaml
fault_sweep:
  boot_cycles: 2
  boot_cycle_hook: path/to/confirm_hook.py
  phase2_fault:
    enabled: true
    first_fault_types: [power_loss] # power_loss or interrupted_erase
    fault_types: [power_loss]
    max_points: 100
  hook_fault:
    enabled: true
    fault_types: [power_loss]
    max_points: 50
```

Gotcha: `phase2_fault` does not sweep the full Cartesian product of every
single-fault point against every recovery write. It uses representative phase-1
points (first/middle/last from each enabled first-cut operation domain) and then
sweeps recovery indices within the programs or erases measured after each first
cut. With `--quick`, first cuts use the main sweep's distinct persistent-state
samples when its trace-based state sampler is available. Each selected first
cut then has its own measured, capped recovery range sampled independently.
Each distinct first cut costs one prefix run and one unfaulted recovery boot.
Measurement batches reuse an available single-worker audit session and cache
each prefix within the audit. Cached counts come only from completed,
uncapped probes of the same cut indices, fault types, torn-word outcome,
evaluation mode, phase and baseline.
`max_points` caps each operation domain at `min(measured, max_points)`;
`--quick` samples that bounded range. An omitted or zero `max_points` uses
the default cap of the smaller of 50 and the first-stage write bound (at
least one). `summary.secondary_stage_bounds` records the cut prefix in
`stage`, the `operation`, its `measured` count, the `cap`, and the
`planned_range` before sampling. A recovery whose measurement does not
finish stops planning with an error. Measurement runs use the same pinned
and sampled torn-word outcomes as their cut prefixes. When `phase2_fault.enabled: true`
and `first_fault_types` is omitted, the loader derives it from
`fault_sweep.fault_types` filtered to `power_loss` and `interrupted_erase`
(falling back to `[power_loss]` when neither is present). Likewise, omitting
`phase2_fault.fault_types` derives recovery-phase fault types from
`fault_sweep.fault_types` (restricted to `power_loss`/`interrupted_erase` when
`state_search` is enabled). Add `interrupted_erase` and keep
`include_erase_fault_points` enabled to include first/middle/last calibration
erases as first cuts. This keeps the execute-mode search bounded while still
exercising the second-stage recovery machinery.

Hook faults and confirmation cycles measure the writes made through the
hook's bus during a clean boot and the between-boot hook. Each enabled family
costs one clean boot and one complete hook invocation before planning.
Their `max_points` values cap the measured write range before `--quick`
sampling. The report records these counts and caps in
`summary.secondary_stage_bounds` with `stage: h` for hook faults and
`stage: cc` for confirmation cycles. A later run that misses a planned
operation remains incomplete with its existing skip reason.

For a calibrated boundary that needs exact phase-1 and recovery operation
indices, provide `pairs`. Each entry is `[first_operation_index,
recovery_operation_index]`. The first index counts writes for the default
`first_fault_types: [power_loss]` and erases for
`first_fault_types: [interrupted_erase]`. If both first fault types are listed,
each pair expands once for each first-cut kind. The recovery index counts writes
for write fault types and erases for `interrupted_erase` or
`multi_sector_atomicity`:

```yaml
fault_sweep:
  include_erase_fault_points: true
  phase2_fault:
    enabled: true
    first_fault_types: [interrupted_erase]
    fault_types: [interrupted_erase]
    pairs:
      - [100, 3]
```

`pairs` requires `phase2_fault.enabled: true`; a profile that supplies pairs
while disabling phase-two fault injection is rejected at load time. An
erase-first profile (`first_fault_types` containing `interrupted_erase`, or
erase-first typed pairs/chains) also requires `include_erase_fault_points` to
resolve to `true` (whether explicitly set or derived from `fault_types`);
explicitly setting `include_erase_fault_points: false` or requesting
`first_fault_types: [interrupted_erase]` when `include_erase_fault_points`
resolves to `false` is rejected by the profile loader.

Explicit pairs replace the representative grid and are unchanged by
`--quick`, `max_points`, and the main sweep's range options. The configured
recovery fault types still apply to every listed pair.
The recovery range is measured after each listed first cut. An explicit
recovery index outside that range is refused after calibration.

For an exact chain of two through eight cuts, use `chains`. Every cut is an
`[operation_index, fault_type]` entry, so write and erase indices can be mixed
without a Cartesian expansion:

```yaml
fault_sweep:
  phase2_fault:
    enabled: true
    chains:
      - [[2, power_loss], [6, interrupted_erase], [1, power_loss]]
```

`chains` accepts `power_loss` and `interrupted_erase`. Each index belongs to
that cut's boot and operation domain: write indices restart at zero for a
`power_loss` cut and erase indices restart at zero for an
`interrupted_erase` cut. A chain is planned exactly once and is unchanged by
`--quick`, `max_points`, and the main sweep's range options. `chains` requires
phase-two injection, cannot be combined with `pairs`, and cannot be combined
with `state_search`. It also requires execute evaluation because each segment
is a live boot. The profile loader rejects chains shorter than two or longer
than eight and rejects negative indices or other fault types.
Each distinct prefix costs a run of that prefix followed by one unfaulted
boot to measure the next cut's range. An explicit later index outside its
measured range is refused. Recovery-state searches select from their recorded
recovery traces and need no separate range-measurement boots. Timed resets
use elapsed-time positions rather than operation counts.

Explicit cascading write/erase points measure an unfaulted recovery after
their first write cut before arming the erase cut. This costs one additional
first-cut boot and recovery boot per distinct first-cut prefix; points sharing
that prefix and torn-word outcome reuse the completed, uncapped count.
A different outcome requires another measurement. An erase index outside that
measured range is refused. `cascade.stage_bounds` records `operation: erase`,
the `measured` count, `cap: null` (the index is explicit), and `planned_range`.
There is no generated cascade grid or cascade sampling cap.

Each cut boot starts from the preceding cut's persistent bytes and MRAM
uncorrectable-word marks. A configured separate OTP peripheral is snapshotted
and restored too; a separate OTP peripheral without its snapshot contract is
refused. An erase first cut requires erase injection and erase tracing, as it
does for an explicit pair. Later erase cuts require the same injection members
but do not require a trace because their indices are explicit. After the last
cut, the ordinary final boot, follow-up cycles, hooks, assertions, and
invariants run unchanged. If the first cut is not reached, the point remains
skipped. If a later cut is not reached because that recovery boot finishes or
fails first, that boot is evaluated as the final boot of the injected prefix.
A two-or-more-cut prefix also runs its ordinary follow-up cycles, postmortem
capture, and resume trace.

The result uses `fault_type: pc` while the host restores the full `pc:` wire
request after validating it. `phase2_fault_chain.cuts` has one ordered record
per injected cut, including its index, write/erase code, address, operation
count, independent torn-word draw, boundary semantic state, and recovery-boot
signals. `cut_count` is the injected count. `requested_cuts` and
`requested_cut_count` retain the complete pasteable request. On a partial
chain, `first_unreached_cut` gives the first missed ordinal and
`first_unreached_cut_record` records its requested index, operation domain,
observed operation count, stop telemetry, and `unreached_reason`. The
top-level `mram_torn_word` or `torn_word` remains the first cut's draw for
compatibility with ordinary point consumers.

#### Recovery-state search

`state_search` is the trace-derived alternative to the representative grid
and hand-written `pairs`. It is off by default. When enabled, the runner keeps
the complete search in one Renode batch, boots each selected first cut once,
and obtains later cuts from that boot's write-and-erase trace:

```yaml
fault_sweep:
  evaluation_mode: execute
  fault_types: [power_loss]
  include_erase_fault_points: true
  phase2_fault:
    enabled: true
    first_fault_types: [power_loss, interrupted_erase]
    fault_types: [power_loss]
    state_search:
      enabled: true
      first_cuts:
        mode: ranges       # quick, all, ranges, or distinct_states
        ranges:
          - {start: 0, end: 8} # inclusive indices in each selected domain
      max_cuts: 2          # default 2; 3 and higher repeat the same process
      max_new_states: 1000
      max_wall_time_s: 900
      address_ranges:      # optional inclusive bus-address ranges
        - {start: 0x00081FE0, end: 0x00081FFF}
      cross_check_every: 100 # 0 disables periodic live chain checks
```

The default order is `breadth_first`. The defaults for `max_new_states`,
`max_wall_time_s`, and `cross_check_every` are the values shown above.
The wall-time limit accepts a positive number up to 86,400 seconds.
`max_new_states` accepts 1 through 1,000,000. See the
[MRAM example profile](../examples/phase2_mram_parity/profile_state_search.yaml)
for a complete configuration.

See [Search orders](#search-orders), [Budgets and checkpoints](#budgets-and-checkpoints),
[Planning and frontier counts](#planning-and-frontier-counts), [Shards](#shards),
and [Recovery coverage](#recovery-coverage). The
[chain corpus](chain-corpus.md) carries selected paths across firmware builds.

##### Cut selection and persistent state

The five first-cut modes (`quick`, `all`, `ranges`, `distinct_states`, and
`keys`) select the normal first/middle/last quick set, all calibration
operations, the union of the configured inclusive index ranges, or the distinct
first-cut representative set (`distinct_states`). If `first_cuts` (or
`first_cuts.mode`) is omitted, the search uses `quick` (first, middle, and last
operation of each selected domain), unless `fault_sweep.sweep_strategy:
distinct_states` is set (which defaults `first_cuts.mode` to `distinct_states`).
`--require-complete-state-search` refuses `first_cut_mode: quick`. `keys`
selects configured build-independent call-context keys:

<!-- docs-test: context=state_search_nested -->
```yaml
first_cuts:
  mode: keys
  keys:
    - kind: write
      function: persist_record
      call_chain: [commit_record, main]
      target: {range: staging, offset: 0x120}
      occurrence: 1
      index_hint: 47
```

The key uses the chain-corpus cut-key contract. `index_hint` records the old
ordinal but is not part of the identity. After the one normal calibration pass,
the runner enriches the trace with DWARF function, call-chain, target, and
occurrence data, then resolves every configured key. Only an `exact` resolution
is accepted. An `approximate` result (including a changed call chain), an
ambiguous match, or `not_found` stops the search instead of silently selecting
the old ordinal. Key selection does not require a configured chain corpus.
Selection is applied independently to the write and erase domains named by
`first_fault_types`; for example, range `0..8` selects those erase indices in an
erase-only search. Address ranges restrict recovery operations that may become
later cuts. Operations outside the ranges still update the computed prefix, so
later states remain exact. When `state_search.address_ranges` is omitted and
`memory.persistent_ranges` is configured, `address_ranges` defaults
automatically from `memory.persistent_ranges`; both `state_search.address_ranges`
and `metadata_fault_regions` accept `{start, end}`, `{base, size}`,
`{range: name}`, and `'persistent_ranges'` shorthand. Similarly, when
`fault_sweep.fault_types` includes `interrupted_erase`,
`fault_sweep.include_erase_fault_points` and omitted
`phase2_fault.first_fault_types` / `fault_types` derive erase participation
automatically.

When `driver_functions` are declared on the profile, Tardigrade strips those
wrapper frames when constructing chain keys, resolving `first_cuts.keys` and
corpus keys, and matching `known_findings` `cut_chain` positions; set
`state_search.chain_keys.strip_driver_functions: false` to retain raw driver
frames.
Operation-qualified torn-word overrides are authoritative for both distinct
first-cut reduction and the subsequent interrupted-operation application.
Multi-component campaigns forward the component profile's overrides into
state search. An override selects generation one's first cut only; later
recovery cuts at the same operation index use the configured deterministic
draw rather than inheriting the first-cut pin.
When `--quick` and `--max-cuts` are combined, in-range override points are
reserved before the cap sampler runs; the command refuses a cap too small for
the required operation edges and pins.

Recovery candidates use `phase2_fault.fault_types`: `power_loss` selects
program operations and `interrupted_erase` selects erase operations. A traced
operation that is not selected still updates the completed prefix. Thus a
program-only search can consume an erase-before-program trace without emitting
an erase cut, chain, or live cross-check. Selecting recovery erase cuts requires
the backend's interrupted-erase injection interface and is refused during
preflight when that interface is absent.

For each recovery operation, the runner applies the completed prefix and the
configured interrupted-write or interrupted-erase rule to an immutable NVM
state. It evaluates a canonical state only once. Identity includes every byte
of the direct NVM backend and every MRAM uncorrectable-word mark. A
controller-backed `slow` backend can participate when its backing `Nvm` owns
the complete persistent state and supplies the same snapshot and trace
contract. A separate persistent NVM controller, a separate OTP peripheral, or
writeback durability is refused before the search. Non-MRAM backends must
provide width-explicit, per-write-accurate write and erase traces. MRAM
backends instead provide an exact program trace containing each whole unit's
intended, pre-program, and completed bytes together with the erase trace. A
missing, truncated, non-contiguous, or geometry-inconsistent MRAM program
trace is refused. For a deferred `tracking_start_address`, the calibration
trace is based on the complete persistent snapshot captured at that boundary.
Each nonterminal recovery boot captures its own boundary snapshot, and its
later cuts are computed from that snapshot rather than from the state at boot.
If a recovery boot reaches its success or failure condition before the
deferred address, its result remains an ordinary evaluated state. The result's
`recovery_tracking_gate.reached` is `false`, its candidate-operation count is
zero, and it contributes no later cuts. No boundary snapshot is required for
that boot because no operation was tracked. A boot that reaches the address
records `reached: true`; its exact trace and base are captured before any
configured follow-up boot, so follow-up execution cannot replace the trace
associated with the evaluated result. The search still refuses a partial or
invalid captured snapshot, or a backend whose snapshot contract does not
cover all bytes, MRAM uncorrectable marks, and declared persistent values.
With an explicit recovery start, the search summary and state records include
`recovery_tracking_start_address` (`0x00000000` denotes reset). Each
nonterminal state's `recovery_tracking_gate` records the start used, whether
it was reached, the trace length in `traced_operations`, and the size after
fault-type and address filtering in `candidate_operations`. At reset the
interrupted state itself supplies the trace base. A nonzero recovery address
requires a backend that captures the complete MRAM state at that boundary.
Because `state_search`
uses execute mode, code must also run from directly executable memory; a pure
`NVMemory` instruction-fetch platform is rejected at profile load time. These
checks prevent the canonical state from omitting persistent data.

NVM is divided into fixed 4 KiB chunks. A write replaces only the affected
chunks and updates their Merkle ancestors; the SHA-256 state identity then
hashes region roots, region geometry, uncorrectable marks, and declared
persistent values. On an Apple M-series development host, a synthetic 1 MiB
flash walk of 24,000 four-byte cuts, including identity calculation, measured
27,779 computed states/second. Recovery boots, rather than identity hashing,
remain the dominant cost.

##### Memory and disk space

The search retains recovery traces for candidate
computation and checkpoint resumption. It stores operations in typed columns
with block-compressed stack contexts. During an audit, the columns of recovery
traces with 8,192 or more operations go into temporary files. At most four of
those traces have their columns loaded at once. The files are removed when the
search returns. The search caches prefix states for up to eight traces and
recomputes prefixes on cache misses.

Budget memory for each concurrent Renode process. Allow a few GiB per process
for the simulator, live trace capture, and boot work, plus space for the
results, frontier, and scheduling indexes. The traces' operation data no
longer has to fit into the same per-process memory budget. Checkpoint writes
encode bounded batches into the existing JSON format. A checkpoint can reach
several GiB on flash-copy workloads, so allow temporary storage for the trace
files and for two checkpoint versions during replacement. A resume currently
reads the whole checkpoint into memory before restoring the search, which can
take substantially more RAM than the original search.

##### Search orders

| `order` | Expansion |
| --- | --- |
| `breadth_first` | Boots first cuts in calibration trace order, then expands recovery traces by depth and trace order. |
| `coverage_guided` | Keeps the first-cut pass and prioritizes recovery paths that reach new code. Requires [recovery coverage](#recovery-coverage). |
| `best_first` | Ranks cuts across generations using storage regions and observed outcomes, with coverage as an additional signal when enabled. See [Best-first ranking](#how-best_first-ordering-works). |
| `write_site` | Ranks cuts across generations by the function and caller that issued each operation. See [Write-site ranking](#how-write_site-ordering-works). |

A newly booted state below the configured depth contributes its recovery
trace, so `max_cuts: 3` computes a third cut by the same rule.
Terminal-generation boots skip unused trace capture. Larger values are accepted
up to eight, but the number of reachable states and recovery boots is the
practical limit.

##### Budgets and checkpoints

`max_new_states` bounds unique exploration boots. A configured recovery
coverage plateau can also stop the search. Corpus replay has its own budget.
Before starting a recovery boot or a live cross-check, the search compares
the remaining `max_wall_time_s` budget with the longest measured operation
of that kind. It stops with `stopped_reason: max_wall_time_s` if the next
operation cannot fit, even if some time remains. It checks the boot again
after a live cross-check. The first observation of each kind can start with
any positive remaining time. An observation that takes longer than estimated
may finish past the wall limit. The summary reports the longest observations
under `longest_work_s` and candidates omitted by
the boot, time, coverage-plateau, depth, and address limits. Deferred searches also report
`recovery_boots_reaching_deferred_gate` and
`recovery_boots_before_deferred_gate`.

When a budget or coverage plateau stops a search with a pending frontier,
the audit writes a JSON checkpoint beside its report. For example, `results/first.json` produces
`results/first.checkpoint.json`. The search summary names the checkpoint and
sets `complete` to `false`. To continue, change either or both budgets in
the profile and pass the checkpoint on the next audit:

```sh
python3 scripts/audit_bootloader.py \
  --profile examples/phase2_mram_parity/profile_state_search.yaml \
  --resume-state-search results/first.checkpoint.json \
  --output results/continued.json
```

Each invocation adds its configured `max_new_states` and `max_wall_time_s`
to the saved limits. Unspent budget carries forward. For example, a search
given three boots followed by a resume given two boots can evaluate five
unique states. Elapsed search time excludes the interval between runs, and
resumed searches reuse the timing observations stored in the checkpoint.

The audit runner uses an inactivity watchdog for the search batch. Startup
uses the configured runner timeout floor. For each recovery operation the
watchdog also allows the configured phase time and three times the longest
observed duration of that operation kind. Each new operation renews the
allowance, including during coverage qualification and final report export.
A resumed search announces the load of its checkpoint first. That allowance
is the startup floor plus one second for every 2 MB of the checkpoint file,
about a third of the slowest rate measured inside Renode, so a 1 GB checkpoint
has the floor plus 500 seconds to load and a hang during the load is still
cut off.
The search saves an initial checkpoint and `results/first.partial.json`
before qualification. A resumed search whose report name gives it the same
checkpoint path as the checkpoint it was restored from keeps that checkpoint
loadable until its own first save is complete, so a run killed during that
save can be resumed again. It saves again after the first completed visit that
has a boot result, and from then on between visits once the previous save is
at least 30 seconds old. Every save is timed, including the time to
assemble the checkpoint. The next save waits at least 19 times the duration
of the last one, and until all saves so far plus one more of that duration
fit in 5% of the wall time since the first save. A checkpoint that takes
longer than about 1.6 seconds to write is therefore written less often as
the results grow, and a save that cost more than the one before it delays
the next. A budget stop writes the final checkpoint before the report is
exported, and a finished search writes none. The summary reports the number
of saves, their total and longest duration, the wall time they are measured
against, and the current interval under `checkpoint_saves`.

The partial report holds the scalar search counters and
`runtime_sweep_results_source`, which names the checkpoint file, its
`results` key, and the number of rows. The rows are stored once, in the
checkpoint. The runner removes the partial report after completion or a
regular limit stop. If
the watchdog kills the suite, both files describe the last save and the
checkpoint resumes from that frontier. Visits completed in the last interval
before the killed visit started can be missing from them and are repeated
after a resume. A failure during startup, before the initial snapshot
exists, can leave neither file.

The checkpoint contains canonical boot results, their recovery traces, the
timing observations, the duration of the previous save, sampling position,
and the ordered visits and trace prefixes still pending.
A resume validates the firmware images, resolved profile (including inherited
settings), Tardigrade revision, Renode version, runtime options, and the
calibration trace and starting state. Only the two budgets may change in the
profile. Normal calibration and control settings still apply. In a resumed
report, each canonical result has `recovery_state_search.resume_origin` set to
`before_resume` or `after_resume`. A finished search sets `complete` to `true`.
When reusing a report path, it marks any older checkpoint at that path final.

A plan-only audit never writes a checkpoint. Resuming requires a normal search.

##### Planning and frontier counts

To size a search, set `plan_only: true` alongside `state_search.enabled: true`
and run the profile normally. After the determinism preflight described below,
the planner boots each distinct first-cut state once. It walks the resulting traces and computes candidate identities in
memory, ending before generation-two recovery boots and live cross-checks.
Planning and full search use the same first-cut pass within their respective
Renode batches.

Both modes report `summary.runtime_sweep.recovery_state_search.first_cut_traces`. Each row
identifies a first cut and any equivalent first cuts that share its boot.
`trace_operations` counts the entire recovery trace. `generation_two_candidates`
counts operations matching both the recovery fault types and address ranges.
A full run reports these counts for every first-cut state it actually booted,
even when a limit stops the search partway through that trace.

After a `max_new_states` or `coverage_plateau` stop, the report counts the
pending candidates and previews up to 4,096 more expansion steps. It stops
previewing after two seconds or at the search wall deadline, whichever comes
first, checked between steps. A step can visit a candidate, filter out an
operation, or discard a depth-limited trace. The preview keeps candidate
identities for deduplication and releases their snapshots as it goes. The
search cursor, canonical boot results and counters saved for resume come
from the search itself.

If the preview stops with trace frames remaining, `frontier_projection`
reports `complete: false`, `stopped_reason` (`step_limit` or `time_limit`),
`expansion_steps`, and `candidates_examined` (including the pending visits).
The corresponding `states_excluded_by_*` counter counts distinct unseen
identities in that inspected portion. `unique_states_seen`, computed and
reused state counters, recovery operation counters and derived point counts
are lower bounds for the known frontier in this case. Projected
`equivalent_chains` and `equivalent_first_cuts` cover the inspected portion.
The full trace counts, boot counts and executed coverage retain their usual
meaning. A wall-time stop counts the pending visits without expanding frames.

A completed plan has `stopped_reason: plan_complete`. Its `generation_two_plan`
totals and its trace rows include the following counts.

- `distinct_candidate_states` counts distinct identities among the filtered
  candidates. The total counts an identity shared by several rows only once.
- `new_states` counts candidates needing their first recovery boot. An identity
  already reached at generation one or earlier in trace order contributes to
  `reused_candidates`. These two counts sum to `generation_two_candidates`.
- `recovery_boots_through_generation_two` includes one boot per distinct
  first-cut state plus the boots for new generation-two states. It sizes a
  complete search through two cuts, before applying full-search limits.

The total `estimated_recovery_boot_time_s` multiplies that boot count by the
mean measured first-cut boot time. The estimate covers recovery boot execution
only. Calibration, hashing, live cross-checks and harness overhead add wall
time. For `max_cuts` above two, `deeper_counts: not_estimated` marks the
limit of the projection. The plan respects the configured budget for actual
first-cut boots and the search wall time. If either prevents a complete plan,
the runner reports the exhausted bound as an error.

##### Shards

To distribute one search, create a small overlay beside the original profile
for each runner. Give all runners the same base profile and shard count. Use
each index from zero through `shard_count - 1` once.

<!-- docs-test: base_dir=examples/phase2_mram_parity -->
```yaml
base_profile: profile_state_search_16_corrupted.yaml
fault_sweep:
  phase2_fault:
    state_search:
      shard_count: 4
      shard_index: 0
      shard_partition: call_context
```

Each runner boots the distinct first-cut states and scans their traces. For
`breadth_first`, `coverage_guided`, and `best_first`, the default
`shard_partition: state_identity` uses the first 32 bits of the persistent
state's SHA-256 identity, interpreted as an unsigned big-endian integer modulo
`shard_count`, to assign each generation-two candidate to one runner.
Equivalent second cuts have the same owner.

Set `shard_partition: call_context` for shard rotation across firmware builds.
This mode derives ownership from the stable chain ID of the ordered
call-context cut keys, excluding each key's ordinal hint. If several cut chains
produce the same full persistent state, the first encountered chain supplies
the partition key and all equivalent chains keep that owner. The complete
`PersistentState.identity_hex()` remains the identity used for state reuse,
intra-run deduplication, equivalent-chain reporting, and offline merge
equivalence. Consequently, an unrelated executable-byte change can change the
full state IDs without redistributing unchanged keyed chains. Call-context
partitioning requires the bootloader ELF and symbolized operation traces; key
resolution fails closed instead of reverting to ordinals or state bytes.
Generation-two merge evidence records the selected key and owner as
`shard_partition_key` and `shard_partition_owner` on each candidate cut.
Use this partition with `order: breadth_first` or `order: write_site`.
`coverage_guided` and `best_first` are rejected because their shard-local
generation-two boots can reorder the generation-one parents; two shards could
then select different first chains for one collapsed persistent state.

`write_site` instead finishes those common first-cut traces on every runner
and ranks all generation-two cuts from the common evidence. With the default
partition it assigns each new state identity to the next shard in round-robin
order. With `shard_partition: call_context`, the stable chain key assigns the
owner while the common rank still controls execution order. Later cuts that
reach the same identity keep its first owner. Thus every runner computes the
same partition without communicating with its peers, and each runner boots
its assigned slice in write-site rank order. Partition rank and owner travel
with the recorded merge edge.

Below generation two, each runner follows its own subtrees. Different
subtrees can converge on the same deeper state, which each runner boots at
most once. A runner that encounters another runner's generation-two root
again at a greater depth leaves that root's expansion to its owner.
Calibration and any ordinary audit points, including the clean control, run
on each runner.

Run each overlay through the usual audit command and merge the JSON reports:

```sh
tardigrade merge-state-search --output merged.json shard-[0-3].json
```

The merger works offline. It checks the firmware and inherited profile
digests, Tardigrade commit, running Renode build, order, shard count, and shard
partition mode. For call-context partitioning it verifies the recorded stable
partition key and owner before replaying the edge, while continuing to merge
and deduplicate rows by the full persistent-state identity. It
requires one report per index and rejects conflicting outcomes for a
persistent state. For `write_site`, it also verifies that complete reports
agree on every partition rank and owner, contain one owner and peer evidence
from every shard for each edge, and cover one contiguous ranking.
It follows the recorded candidate edges using the configured order, restores
equivalent chains and applies the original state budget to the union.
Durable shard evidence includes every candidate edge that led to a boot, so a
shard with `frontier_projection.complete: false` can still be merged. The
merger reconstructs booted rows and applies the global budget from those
edges. Its merged `frontier_projection` is also incomplete, and its projected
state, operation, reuse and equivalence counters are lower bounds over the
recorded prefix. Candidate snapshots are not retained. Resumed shards still
require matching cumulative budgets.
`summary.runtime_sweep.recovery_state_search` contains the search counts.
The merged main runtime sweep includes one copy of the ordinary points.
Known-finding classes and their named metadata ranges travel in each shard's
report context. The merger recomputes `known_findings`,
`known_finding_counts`, and `unclassified_findings` from the merged rows, with
the same classification rules and named-address resolution as an unsharded
run.
The output records which shards hit a bound in
`state_search_merge.stopped_shards`. Any such stop makes the merged search
incomplete, even if another runner observed the same state. Wall limits apply
to each runner. The merged elapsed time is the longest shard search time.

Generation-two periodic live checks use the shared discovery order. When
periodic cross-checks are enabled, each runner also records live-check
evidence for the deeper candidate chains in its subtrees so the merged report
retains the exact checks selected by an unsharded search.

Resume a shard with the same `shard_index`, `shard_count`, and
`shard_partition`. Changing any of them is refused before continuing. The
checkpoint retains the runner's ownership
and merge evidence along with the ordered frontier. Merge completed resumes
using the same cumulative budgets across runners. With `plan_only: true`, each
runner predicts its own generation-two candidates and boots, including its
repeated first-cut boots. A `write_site` shard performs the same common rank
and partition pass used for execution, without booting generation-two states.
In each first-cut trace, `generation_two_candidates` counts all cuts passing
the type and address filters. The shard also reports
`owned_generation_two_candidates` once it has classified every candidate in
that trace. The shard plan totals count owned candidates. A plan contains no
deeper verdicts for a merge.

##### Live checks and preflight

The first generation-two state and every `cross_check_every`th boot thereafter
(measured by the global search boot ordinal, including first-cut boots) is also
reproduced through the established two-cut live injector (when
`cross_check_every > 0`, ensuring searches with fewer than `cross_check_every`
boots still run at least one live check). At
generation three and later, the rate applies to candidate chains, including a
chain whose computed state was already seen and therefore needs no additional
recovery boot. Those chains use the explicit chain injector, including erase
cuts anywhere in the chain. All persistent bytes, MRAM uncorrectable marks, and
declared persistent values must match. The first mismatch aborts as an
infrastructure error and names the first differing address or value. If the
computed state exists but the live chain does not reach one of its cuts, the
injector first evaluates that live recovery boot, then reports a
`recovery_state_cross_check_cut_not_reached` infrastructure error naming the
cut and preserving the live outcome and fault class. It is never accepted as
a successful comparison. A checked equivalent chain carries its own
`cross_check` record.

Recovery-state search assumes that restoring the persistent bytes and
uncorrectable-word marks reproduces the inputs that determine the recovery
boot's storage operations. A clock or free-running counter that survives
reset, uninitialized RAM, interrupt timing, entropy, host messages, and a
stateful harness hook can all break that assumption. For example, writing a
timestamp to a journal can change its contents while leaving every write
address unchanged.

The [free-running counter example](../examples/phase2_mram_parity/RUNNING.md)
uses an explicit live pair when the value at the recovery write depends on
elapsed time. Its separate plan shows the computed search candidates.

On a mismatch, `recovery_trace_comparison` records both starting-state
digests, the lengths of the two streams through the cut, the full length of
the computed-source trace, and the first differing operation (zero-based).
Each side gives the operation, address, width, issued data in memory order,
PC and virtual microseconds since recovery reset when available. Debug
information and the captured call chain supply the function and source line.
For a differing byte the comparison identifies its last completed writer on
each side and whether the interrupted operation also covered the byte. A missing event denotes an exhausted trace. The report
distinguishes changed data in the same operations (different inputs to those
writes), a different operation sequence, a shorter boot, different virtual
time at an otherwise identical operation, and identical inputs and issued
operations that produced a different persistent state (a replay defect). PC,
time and stack metadata help explain a difference but do not participate in
storage-operation equality, except in the recovery coverage parity check,
where virtual microseconds since recovery reset at each operation and the
boot outcome have to match as well.

Set `state_search.determinism_preflight` to a positive count to check that
many distinct selected first-cut states before admitting any search state.
For each sample the runner boots the computed first-cut state twice, then
recreates the first cut with the live injector and traces its recovery to
completion. The report records both comparisons. A different starting state
or storage trace stops the search with an infrastructure error. A normal
search defaults to zero samples when `determinism_preflight` is omitted.
Omitting `determinism_preflight` with `read_set_reuse` or `recovery_coverage`
enabled automatically runs 1 preflight sample; explicitly setting
`determinism_preflight: 0` alongside either feature is rejected at profile
load. Under `replay_only: true`, determinism preflight boots are never run.
Under `plan_only: true`, determinism preflight runs only when
`determinism_preflight` is explicitly set to a positive integer (auto-preflight
from `read_set_reuse`, `workers`, or `recovery_coverage` is skipped, so omitting
`determinism_preflight` under `plan_only` records zero preflight samples). The
sample count is limited
by the number of distinct selected first cuts. Recovery coverage adds a fourth
boot with no recorder on its preflight sample; see
[Recording parity check](#recording-parity-check).

Each returned result is an ordinary recovery result, so follow-up boots,
hooks, assertions, and invariants run unchanged. `recovery_state_search`
records the cut chain, generation, state identity, equivalent chains, and a
pasteable `phase2_fault_pair_yaml` for a two-cut path. For a deeper path it
records `phase2_fault_chain`, `phase2_fault_chain_yaml`, and a complete
`phase2_fault_yaml` containing `chains`. The batch summary keeps
single-cut and deeper-cut boot counts separate and reports operations
considered, states computed, states booted and reused, cross-check totals, and
bound exclusions. It additionally reports selected, computed, booted, and
reused states separately for program-first and erase-first roots. Canonical
point accounting uses `state_search_single_cut` for program-first states and
`state_search_single_cut_erase` for erase-first states.

Pass `--require-complete-state-search` when an audit must exhaust the search
rather than merely report the configured stopping bound. The gate requires a
`complete` stop, a non-`quick` `first_cut_mode`, at least one selected first
cut and booted state, every selected first-cut state to be computed, zero
out-of-range first cuts, all live cross-checks to pass (and at least one live
cross-check or passing `determinism_preflight` whenever generation-two+ states
were booted or `cross_check_every: 0`), balanced corpus replay accounting with
zero `entries_not_found`, `entries_approximate`, and `entries_deferred` (pass
`--allow-deferred-corpus-replay` to opt out of the zero-deferred check),
balanced computed, booted, and reused state counts, complete campaign
integrity, and zero unclassified findings. A configured corpus must contain at
least one entry; pass `--allow-empty-corpus` for the intentional first run of a
new corpus.
Classified findings do not fail this gate. Composite-action callers can apply
the same check to a saved report with
`scripts/action_helpers.py require-bounded-state-search-report --policy complete`.
That helper accepts the same `--allow-empty-corpus` and
`--allow-deferred-corpus-replay` exceptions;
`--max-new-states` is not required for that policy. A sharded audit records the
policy in each shard and reapplies it after offline merging.

Second cuts support the `fast`, `mram`, and controller-backed `slow` backend
kinds, with two controller-specific limits. In state evaluation, a program
power-loss pair applies the first interrupted copy, the recovery copy with its
second interruption, and the final uninterrupted recovery copy to the same
persistent `Nvm` bytes. Other second-cut fault types return
`phase2_state_mode_fault_type_unsupported`. In execute evaluation, all three
boots use the controller's backing `Nvm` for snapshot and restore, but the CPU
code must live in directly executable memory; therefore pure `NVMemory` boot
platforms remain refused while hybrid code-plus-controller-storage platforms
are supported. Erase-first live points require both the erase-trace interface
and the interrupted-erase injection interface; controller-backed and OTP
storage fail that capability check before loading or booting states. OTP fault
types are not supported as recovery cuts.

The first cut draws `torn_word` or `mram_torn_word` with its own first-cut index,
applies that outcome to either the interrupted program or erase, and records it
as `phase2_fault.p1_torn_word` or `phase2_fault.p1_mram_torn_word`. The second
cut draws and records its outcome independently. The first cut's persistent
bytes and MRAM uncorrectable-word marks are restored
together before the recovery boot. This applies to `MappedMRAMTracker` and
directly selected `NVMemory`. If the recovery boot repairs a marked word, the
repair clears that mark normally. After the second cut, its complete set of
remaining marks is restored with the second snapshot before the final boot.
Uncorrectable reads made by the recovery boot are recorded under
`phase2_fault.recovery_boot_signals`; reads made by the final boot remain in the
result's top-level `signals`. Both locations use the same `uncorrectable_read`
fields as a single-cut result, including count, word and access addresses, and
PC.

The final boot participates in `boot_cycles` and `boot_cycle_hook` exactly like
a single-cut point. When `boot_cycles` is greater than one, the result contains
`boot_cycles` and `multi_boot_analysis`, and host-side invariants inspect those
cycles normally. A configured state probe runs for each cut's `fault_snapshot`
boundary and for every final/follow-up boot. The two boundary states are also
available as `phase2_fault.p1_fault_semantic_state` and
`phase2_fault.p2_fault_semantic_state`; the second is the result's
`fault_semantic_state` used by fault-boundary invariants.

The recovery boot can terminate on an uncorrectable read before it reaches the
configured second-cut index. Such a point keeps the existing
`phase2_no_write_at_index` (or `phase2_no_erase_at_index`) skip reason, while
its recovery-boot uncorrectable-read telemetry remains available.

#### Recovery coverage

`recovery_coverage` records which basic blocks, functions, and (when DWARF
`.debug_line` tables are present) source lines in the bootloader's recovery
scope execute during the clean control boot and each fault-injected recovery
boot. It is off by default (`enabled: false` when omitted) and requires
`fault_sweep.mode: runtime` with effective `evaluation_mode: execute`. You can
place the block either at `fault_sweep.recovery_coverage` or nested at
`fault_sweep.phase2_fault.state_search.recovery_coverage` (configuring both in
the same resolved profile is rejected).

Minimal profile fragment enabling recovery coverage on an execute-mode sweep:

```yaml
fault_sweep:
  evaluation_mode: execute
  recovery_coverage:
    functions: [Reset_Handler, HardFault_Handler]
```

Combining recovery coverage with `coverage_guided` state search and a plateau
stop condition (`examples/phase2_mram_parity/profile_state_search_coverage.yaml`):

<!-- docs-test: base_dir=examples/phase2_mram_parity -->
```yaml
base_profile: profile_state_search.yaml
name: phase2_mram_state_search_coverage
description: Coverage-guided recovery-state search with per-function and per-line recovery coverage.
fault_sweep:
  recovery_coverage:
    functions: [Reset_Handler, HardFault_Handler]
  phase2_fault:
    state_search:
      order: coverage_guided
      max_boots_without_new_coverage: 4
```

##### Profile keys and defaults

Under `fault_sweep.recovery_coverage` (or
`fault_sweep.phase2_fault.state_search.recovery_coverage`; unknown keys are
rejected):

| Key | Default | Description |
| --- | --- | --- |
| `enabled` | `false` when mapping is omitted; `true` when mapping is present | Enables static scope resolution and per-boot coverage recording. Requires `fault_sweep.mode: runtime` and effective `evaluation_mode: execute`. |
| `functions` | `[]` | List of non-empty function queries matched against ordinary and inlined functions in the symbol source (`symbols_elf` when set, otherwise `bootloader.elf`). |
| `function_match` | `"substring"` | Non-glob matching policy. `"substring"` preserves compatible contains matching; `"exact"` selects only the exact name or compiler clones with that clone-stripped base. |
| `source_files` | `[]` | List of non-empty source-file queries matched against DWARF `.debug_line` entries in the symbol source. |
| `address_ranges` | `[]` | List of `{start: <int>, end: <int>}` inclusive bus-address mappings (`0 <= start <= end <= 0xFFFFFFFF`). |
| `mechanism` | `"auto"` | Collection mechanism: `"auto"`, `"oneshot_address_hooks"`, `"block_begin_hook"`, or `"execution_tracing"`. `"auto"` keeps the first of `block_begin_hook`, `oneshot_address_hooks`, `execution_tracing` whose recorded boot matches an unrecorded one; see the mechanism table below. |

When `recovery_coverage` is enabled, at least one of `functions`,
`source_files`, or `address_ranges` must be non-empty.

Resolved coverage and state-search JSON stays in the compatible
`RECOVERY_COVERAGE_B64` and `PHASE2_STATE_SEARCH_B64` Robot variables through
64 KiB. Above that threshold the runner writes a versioned, length- and
SHA-256-verified envelope inside the point's run directory and passes
`RECOVERY_COVERAGE_FILE` or `PHASE2_STATE_SEARCH_FILE`. The runtime verifies
the file before the first boot and fails with the file-variable name when it
is missing, malformed, or truncated. This transport does not alter the JSON
payload.

Under `fault_sweep.phase2_fault.state_search`:

| Key | Default | Description |
| --- | --- | --- |
| `order` | `"breadth_first"` | Expansion order for state search: `"breadth_first"`, `"coverage_guided"` (requires `recovery_coverage` to be enabled), `"best_first"`, or `"write_site"`. |
| `max_boots_without_new_coverage` | `null` | Optional positive integer (`1..1000000`; alias `plateau_boots`, mutually exclusive). Stops state search with `stopped_reason: "coverage_plateau"` when this many consecutive recovery boots reach no new probe PCs. Requires `recovery_coverage` to be enabled and works with every order. |

##### Scope resolution

`build_recovery_coverage_scope` (`scripts/recovery_coverage.py`) resolves the
configured selectors into half-open Thumb code intervals, in-scope functions,
basic blocks, and optional DWARF source lines at profile load time:

- **Function queries (`functions`)**: Requires the symbol source with `STT_FUNC`
  symbols in `.symtab`. Each defined `STT_FUNC` symbol's entry address has bit 0
  cleared (`st_value & ~1`); if `st_size == 0`, the symbol's end address is
  inferred from the next higher function symbol's start address. Compiler clone
  suffixes (`.constprop.<N>`, `.isra.<N>`, `.part.<N>`, `.cold.<N>`, `.ipa.<N>`,
  `.modref.<N>`, `. artificial.<N>`) are stripped iteratively when matching. If
  a query contains glob metacharacters (`*`, `?`, `[`), case-sensitive
  `fnmatchcase` is tested against both the raw symbol name and its
  clone-stripped base name. Otherwise a query matches if the raw or
  clone-stripped symbol equals the query or contains the query as a substring.
  Whenever a symbol matches, all ELF functions sharing the same clone-stripped
  base name are included. Every query must match at least one symbol or profile
  loading fails and lists available function symbols.
- **Inline functions**: `DW_TAG_inlined_subroutine` ranges are resolved through
  their name or abstract origin and participate in the same query policy.
- **Code bounds**: symbol, inline, and line-table spans outside executable
  `PT_LOAD` segments are discarded. The scope reports discarded symbol and
  line-span counts under `dropped_out_of_code`, preventing linker tombstones
  from placing hooks in unrelated memory.
- **Source-file queries (`source_files`)**: Requires the symbol source with DWARF
  `.debug_line` information (refused if `.debug_line` is absent). DWARF file
  paths are normalized with forward slashes relative to the repository root or
  ELF directory when inside them (or basename for external absolute paths), and
  each line span also retains its full path from the DWARF compilation and
  include directories.
  Queries containing `*`, `?`, or `[` match via `fnmatchcase` against the
  normalized path, full path, or basename; literal queries match the exact
  normalized path, exact basename, or a boundary-aligned suffix of the full
  path. Every query must match at least one DWARF line span. The resolved scope
  records the full paths selected by each query under `matched_source_files`.
- **Address ranges (`address_ranges`)**: Each `{start, end}` mapping (inclusive)
  is aligned to Thumb halfwords as the half-open interval
  `[start & ~1, max((start & ~1) + 2, (end + 2) & ~1))`. `bootloader.elf` is
  optional when only `address_ranges` is configured; if `bootloader.elf` is
  present, overlapping ELF functions, literal pools, basic blocks, and DWARF
  lines are still resolved, while any active interval not overlapped by an ELF
  function receives a synthetic function entry named
  `range_0xXXXXXXXX_0xYYYYYYYY` (`synthetic_range: true`).
- **Active intervals and basic-block discovery**: All selected intervals are
  merged into sorted, non-overlapping half-open `active_intervals`. Any ELF
  function overlapping an active interval is included in `functions` (duplicate
  static symbol names are disambiguated in `id` as `<name>@0xXXXXXXXX`).
  Literal pools identified from `$t`/`$d` ELF mapping symbols and PC-relative
  literal loads (`LDR Rt, [PC, #imm]`, `LDR.W Rt, [PC, #+-imm12]`,
  `LDRD Rt, Rt2, [PC, #+-imm8*4]`) are excluded. Remaining code is disassembled
  as M-class Thumb (using Capstone when installed, or the built-in pure-Python
  Thumb-1/Thumb-2 decoder) and partitioned into basic blocks at chunk starts,
  function entries, instructions immediately following branches or PC-writing
  instructions (`b`, `bl`, `blx`, `bx`, `bxj`, `b<cond>`, `cbz`, `cbnz`, `tbb`,
  `tbh`, `it*`, and `pop`/`ldm`/`ldr`/`mov`/`add`/`sub` writing `pc`), and
  in-chunk immediate branch targets. Any leader landing on the second halfword
  of a 32-bit Thumb-2 instruction is snapped back to that instruction's start
  PC. The sorted unique basic-block start addresses (with bit 0 cleared) form
  `probe_pcs`.
- **Granularity**: When DWARF `.debug_line` spans overlap the active scope,
  `line_info_available` is `true`, `granularity` is `"function_and_line"`, and
  each `file:line` entry is linked to the `probe_pcs` of basic blocks
  overlapping its clipped spans. When the ELF lacks `.debug_line`,
  `line_info_available` is `false`, `granularity` is `"function_only"`,
  `lines` is `[]`, `line_summary` is `null`, and `line_info_notice` explains
  that coverage is reported per function only.

##### Recovery coverage collection mechanisms

Renode 1.17.1 is the supported release. The table records historical
five-boot measurements from Renode 1.17.0 and 1.16.1 on the MRAM fixture
described under [Limits and run-time cost](#limits-and-run-time-cost).

| Mechanism | How it records | Cost per boot | Known limits |
| --- | --- | --- | --- |
| `block_begin_hook` | One `cpu.SetHookAtBlockBegin` callback for the boot. | `0.008–0.010 s` (`0.050–0.053` of the boot), plus one callback per executed translated block: a boot that spins in a busy loop pays for every iteration until the profile's stall limit ends it. | Reports translated-block entries, so a static basic block reached only by fall-through is not reported separately. Renode has one block-begin hook per CPU. A hook the profile's `setup_script` installed keeps running ahead of the recorder and is put back at teardown; each boot record says so in `recovery_coverage.profile_block_begin_hook` (`chained`, `none`, or `unknown` when the Renode build does not expose the installed hook, in which case the profile's hook is displaced for the recorded boot). |
| `oneshot_address_hooks` | `cpu.AddHook` at every `probe_pcs` leader; each hook records and removes itself on its first hit, and unhit hooks are removed at teardown. | About `0.009 s` on 1.17.0 and `0.013 s` on 1.16.1 (`0.057–0.065` of the boot). Setup and teardown grow with the probe count. | Exact static basic-block reachability. Each hook ends the translated block at its address, and Renode reports elapsed virtual time when a hook fires. Firmware that reads a timer or free-running counter in the recorded region therefore reads a different value than it does without recording. On `examples/recovery_coverage_parity` the recorded boot issued its first counter-derived write at `12.24 us` with a counter value of 12, the unrecorded boot at `0.0 us` with 0. Firmware that reads no clock still shows the shift in operation times (`0.21 us` against `0.0 us` on `examples/recovery_boot_path_parity`, `0.27 us` against `0.17 us` on `examples/phase2_mram_parity`), so the parity check refused this mechanism in a state search on every fixture it was tried on. |
| `execution_tracing` | A Renode PC trace file per boot, parsed and deleted at teardown. | `0.161 s` on 1.17.0 and `0.186 s` on 1.16.1 (`0.654–0.678` of the boot) on the small fixture; about five times the boot time on a full bootloader. | For when an instruction-level trace is needed as evidence and the other two cannot be used. The buffered writer can miss instructions in an asynchronous fault dispatch or at the very end of a boot. |

`examples/recovery_coverage_parity/profile.yaml` is the fixture for this
table: its firmware persists a free-running counter sampled in the middle of
recovery. `profile_fault_loop.yaml` in the same directory has firmware that
faults repeatedly and a `setup_script` whose own block-begin hook ends such a
boot.

`mechanism: auto`, the default, tries the mechanisms in table order and keeps
the first one that passes the parity check below. Outside a state search there
is no check, and `auto` means `block_begin_hook`. Before this check existed
the default was `oneshot_address_hooks`.

###### Recording parity check

A state search with coverage enabled qualifies the mechanism on at least one
distinct first-cut state before it admits any search state, even when
`state_search.determinism_preflight` and `state_search.cross_check_every` are
both zero. For that state it boots:

1. the computed state with recording on;
2. the computed state with no recorder installed at all;
3. the computed state with recording on again;
4. the first cut recreated by the live injector, with recording on.

`recording_on_vs_off` compares boots 1 and 2, `computed_vs_live` boots 1 and
4, and `computed_vs_repeat` boots 1 and 3. Operation order, issued data,
virtual time at every operation, starting state, tracking base and boot
outcome all have to match. The live boot installs the same hooks as the
computed boot, so the two paths cannot differ because of the recorder.

- With a configured mechanism, a `recording_on_vs_off` difference ends the run
  with one infrastructure row whose `error_kind` is `recovery_coverage_parity`
  and whose `error` names the mechanism. No search state is booted.
- With `auto`, a `recording_on_vs_off` difference moves on to the next
  mechanism. If none passes, the run ends with the same error for the last one
  tried.
- A `computed_vs_live` (once `recording_on_vs_off` passes) or
  `computed_vs_repeat` difference is a `recovery_state_determinism_preflight`
  error and is never attributed to the recorder.

The report records the choice under `recovery_coverage.mechanism_selection`
(`requested`, `selected`, and one `candidates` entry per mechanism tried with
`parity` and, on failure, `failed_comparison` and `classification`). Each
preflight sample carries `coverage_mechanism`. `recovery_coverage.mechanism`
and every `coverage_by_boot` entry name the mechanism that recorded the boot;
`requested_mechanism` is what the profile asked for. The control boot runs
before the check, so under `auto` it is recorded with `block_begin_hook` even
when the check goes on to select another mechanism for the cut boots.

The check only sees the sampled first-cut states. Raise
`determinism_preflight` to sample more of them.

##### Read-set outcome reuse (`read_set_reuse`)

By default, state search only reuses an already-booted state when a later state
has the exact same full persistent-memory hash (`states_reused_exact`). Under
modes such as `corrupted`, cuts that corrupt bytes the recovery path never reads
still produce distinct full-image hashes.

Set `state_search.read_set_reuse` to `true` or a mapping to cache each booted
state's observed persistent-memory read set alongside its outcome, recovery
trace, final persistent-state delta, and probe output:

```yaml
fault_sweep:
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      determinism_preflight: 1
      read_set_reuse:
        enabled: true
        verify_every: 10
        max_entries: 4096
```

- **Determinism gate**: Read-set reuse activates only after the determinism
  preflight passes (enabling `read_set_reuse` runs at least one determinism
  preflight sample when read tracking is complete). If determinism preflight
  does not pass, read-set reuse is refused with
  `refused_reason: determinism_check_not_passed`.
- **Complete read observability gate**: Read-set reuse activates only when every
  read path to persistent memory is observed by the emulator (`NVMemory`,
  non-XIP `MappedMRAMTracker` without DMA bus masters, internal `SPINORFlash`,
  `I2CEEPROM`, `CFIFlash`, custom `extra_peripherals` implementing the opt-in
  read-tracking contract below, plus state-probe and boot-cycle-hook reads). For
  memories with reads the emulator cannot see—such as `MappedMemory`-backed fast
  flash controllers, unobserved XIP execution out of `MappedMRAMTracker`,
  DMA-accessible `MappedMemory`, or untracked OTP/secondary persistent
  regions—read-set reuse is refused and
  `recovery_state_search.read_set_reuse.refused_reason` reports the untracked
  region and cause.
- **XIP-from-NVM chips with declared persistent ranges**: On MCUs that execute
  immutable firmware directly out of the same memory-mapped flash or MRAM that
  stores mutable persistent records (for example, a 2 MiB mapped device with
  immutable code at `0x000000–0x1BFFFF` and mutable records at
  `0x1C0000–0x1FFFFF`), declare the mutable persistent subranges under
  `memory.persistent_ranges` (or constrain mutations with
  `state_search.address_ranges` disjoint from `bootloader_entry` /
  `bootloader_region`):

  ```yaml
  memory:
    persistent_ranges:
      - name: records
        start: 0x001C0000
        end: 0x001FFFFF
        # Half-open {base: 0x001C0000, size: 0x00040000} is also accepted.
  ```

  When declared persistent ranges are strictly disjoint from executable code,
  the emulator scopes both `PersistentReadSetTracker` and
  `PersistentReadObserver` to those ranges so instruction fetches and constant
  reads from the fixed code range do not trip `mapped_memory_xip_unobserved` or
  `insn_fetch`. The entire non-persistent complement (bytes and ECC marks) is
  hashed once as an immutable input (`immutable_region_sha256`) and checked per
  state via `PersistentState` chunk leaves; any write outside the declared
  persistent ranges marks the read set incomplete
  (`write_outside_observed_persistent_ranges`), and any instruction fetch inside
  the persistent ranges still fails closed with `mapped_memory_xip_unobserved`.
- **Separate accounting and sampled verification**: `recovery_state_search`
  reports `states_reused_exact` and `states_reused_by_read_set` separately
  (`states_reused == states_reused_exact + states_reused_by_read_set`), along
  with `read_set_reuse` counts (`hits`, `entries_recorded`, `verifications_run`,
  `verifications_passed`, `verifications_failed`). Every `verify_every` hits
  (starting with the first hit) is verified by a real boot comparing boot
  outcome, slot, fault class, follow-up cycles, probe output, recovery
  operations, and exact final persistent state; any disagreement fails closed
  with `recovery_state_read_set_mismatch`.
- **Deeper cuts**: A state reused by read set at depth `< max_cuts` still
  expands deeper cuts from its own persistent bytes so unread differences are
  preserved if a deeper cut triggers a fallback path that reads them.
- **Sharded state search (`shard_count > 1`)**: Each shard runs a shard-local
  read-set cache with the same determinism preflight, complete read
  observability gate, sampled verification, and unread-byte preservation for
  deeper cuts. Offline shard merging (`tardigrade merge-state-search`) replays both
  booted states and read-set-reused virtual parents across shards, preserving
  merged parity and aggregating `read_set_reuse` verification and hit counts.
  Read-tracking observability diagnostics (`read_tracking_complete`,
  `read_tracking_incomplete_reason`, `untracked_regions`) are always evaluated
  orthogonally to non-observability refusals such as `plan_only` or
  `replay_only`.

##### Snapshot-before-first-persistent-read boot starts (`snapshot_start`)

When firmware spends substantial time in ROM, clock, or hardware initialization
before its first read of persistent memory, every recovery-search boot repeats
that identical prefix.

Set `state_search.snapshot_start` to `true` or a mapping to capture an emulator
snapshot once per campaign (or stimulus/setup variant) immediately before the
first persistent read, then restore that snapshot and overlay each candidate
state's persistent image before resuming execution:

```yaml
fault_sweep:
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      snapshot_start:
        enabled: true
        verify_every: 10
        # Accelerate warm-reset follow-up boot cycles (boot_cycles > 1) as well
        # as cycle 0 (default: true). Set false for cycle-0-only snapshot starts.
        followup_cycles: true
        # Optional explicit snapshot PC (integer, hex string, or ELF symbol).
        # Omit to discover the instruction immediately before the first
        # persistent read automatically.
        # address: "0x10000308"
```

- **Pre-read safety gate**: Snapshot capture runs with persistent first-read
  observation active and enforces the same multi-region safety checks as
  `read_set_reuse`: targets with secondary untracked persistent peripherals
  (`OTPMemory`, secondary `NVMemory`, `SPINORFlash`, `I2CEEPROM`, `CFIFlash`,
  or declared `backend.otp`), non-`nvm` regions or `persistent_values`,
  multi-CPU targets, non-CPU DMA bus masters, or stimulus events delivered
  before the snapshot point are refused up front. If early boot reads or writes
  persistent memory before or at the snapshot point (including XIP execution
  overlapping observed persistent ranges, or an explicit `address` reached
  after an earlier persistent read), snapshot starts are refused and
  `recovery_state_search.snapshot_start` reports `refused_reason` and
  `earliest_read` (`address`, `offset`, `width`, `pc`, `operation`,
  `virtual_us`, `wall_us`, `instructions`). On XIP-from-NVM chips that declare
  `memory.persistent_ranges` (or XIP-disjoint `state_search.address_ranges`),
  first-read observation is scoped to those persistent subranges so snapshot
  capture stops immediately before the first read of persistent records and
  overlays only the persistent subranges on restore (falling back to a cold
  boot for any candidate whose immutable code region digest differs from
  `immutable_region_sha256`).
- **Recovery `setup_script` and host-stimulus re-arming**: Because `Load @`
  deserializes a fresh `Machine` instance and drops non-serialized IronPython
  peripheral delegates (such as UART `CharReceived` callbacks), snapshot-started
  boots hold `stimulus` delivery across `load_machine_snapshot()` and
  persistent-memory overlay, re-queue fault-phase declarative stimulus frames,
  re-run the active recovery `setup_script`, and then release delivery and call
  `stimulus.after_machine_reset()`. Profiles whose `setup_script` is safe to
  re-attach listeners and queue per-boot frames at the snapshot point work
  seamlessly; if a `setup_script` alters mid-boot state in a way that disagrees
  with cold boot, boot-1 cold verification catches the mismatch and falls back
  cleanly to cold boots.
- **Cycle-0 and follow-up cycle scope**: By default (`followup_cycles: true`,
  reported as `scope: "cycle_0_and_followup"`), `snapshot_start` captures a
  warm-reset pre-first-read snapshot variant for follow-up boot cycles
  (`boot_cycles > 1`) in addition to cycle 0, subject to the same pre-read
  safety gate and sampled `verify_every` cold-boot verification against
  `restore_flash_and_boot(current_flash)`. Set `followup_cycles: false`
  (`scope: "cycle_0_only"`) to accelerate cycle 0 only.
- **Sampled cold-boot verification, fallback, and wall-time accounting**:
  Starting on the first snapshot-started boot and every `verify_every` snapshot
  boots thereafter, the harness runs a cold boot of the exact same state and
  compares boot outcome, slot, fault class, recovery write count, follow-up
  cycles, probe output, recovery operations, and exact final persistent state.
  Follow-up snapshot boots on non-outer-verified states are similarly verified
  every `verify_every` follow-up boots. If any verification disagrees, the cold
  boot's result is used and snapshot starts automatically fall back to cold
  boots (`fallback_to_cold: true` / `followup_fallback_to_cold: true`), **and**
  because up to `verify_every - 1` earlier snapshot-started boots since the last
  passing check were not verified cold, the audit verdict becomes
  `INCONCLUSIVE`, `security_aggregate` marks the run inconclusive, and
  `--require-complete-state-search` fails naming
  `recovery_state_search.snapshot_start.verifications_failed` (or
  `recovery_state_search.snapshot_start.followup_verifications_failed`).
  `recovery_state_search.snapshot_start` records both `capture_wall_s` and
  `verification_wall_s` (the wall time of discarded verification boots), which
  `tardigrade perf analyze` reconciles under
  `audit.campaign_wall_time_breakdown.phases_s` (`snapshot_capture_s`,
  `snapshot_verification_s`) and `audit.boot_time_breakdown.snapshot_overhead`.
- **Virtual-time continuity**: Operation timestamps (`virtual_us_since_reset`)
  and `boot_entry_hits` are offset by the captured snapshot's elapsed virtual
  time and pre-snapshot boot entry so recovery trace timing and reset detection
  match cold boots.

##### Concurrent multi-worker search (`workers`)

By default, a single recovery state search boots one candidate state at a time
in one emulator process. To scale across cores on one machine without sharding
the search or running an offline delta merge, configure `state_search.workers`
as an integer (`1` through `64`) or `auto`, or pass `--workers N` /
`--workers auto` on the CLI:

```yaml
fault_sweep:
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      workers: auto # or {mode: auto, max: 2, growth_factor: 1.75, headroom: 0.85}, or integer 1-64
      max_workers: 2 # optional ceiling (1-64) when using workers: auto
      worker_memory_growth_factor: 1.75 # optional multiplier (>= 1.0) for sustained multi-boot RSS
      worker_memory_headroom: 0.85 # optional usable memory fraction in (0, 1]
```

- **Memory-aware `auto` sizing**: Setting `state_search.workers: auto` (or
  passing `--workers auto`) measures one worker's peak process-tree RSS during
  calibration, scales it by `worker_memory_growth_factor` (default `1.0`, to
  account for sustained multi-boot RSS growth above single-boot calibration),
  reads cgroup v2 `memory.max` (falling back to host available RAM when `max`
  or unavailable), and runs
  `min(requested or CPU count, max_workers, floor(limit * headroom / adjusted_peak))`
  workers (minimum `1`), logging a warning whenever the memory cap lowers the
  count. Use `max_workers` (or `workers: {mode: auto, max: K}`) to bound
  concurrency on large runners while still scaling down automatically on smaller
  containers. Explicit integer counts keep their exact value and log a warning
  when projected memory exceeds the limit.
- **Deterministic commit order**: One authoritative `RecoveryStateExplorer` (or
  `ShardedRecoveryStateExplorer` when `shard_count > 1`) on
  the host dispatches up to `N` independent frontier states owned by the active
  shard concurrently across `N` persistent Renode worker processes and commits
  outcomes strictly in canonical serial order. Report rows, exact and read-set
  reuse decisions, shard partition evidence, and corpus updates match a
  `workers: 1` run byte-for-byte.
- **Utilization and memory reporting**: `recovery_state_search` records
  `workers`, `worker_utilization` (`workers`, `workers_used`, `wall_time_s`,
  `total_active_s`, `total_idle_s`, `aggregate_utilization`, `boots_completed`,
  `speculative_boots_discarded`, and `per_worker` breakdowns), and `memory`
  (`run_peak_rss_bytes`, `worker_peak_rss_bytes`, `max_worker_peak_rss_bytes`,
  and `cgroup_memory_peak_bytes` when readable).
- **Fail-closed crash and OOM handling**: If any emulator worker crashes, times
  out, or encounters an IPC/protocol error, all peer workers are terminated
  immediately and the infrastructure failure is reported identically to a serial
  boot failure without dropping or duplicating any state. If a worker dies from
  `SIGKILL` while cgroup v2 `memory.events` `oom_kill` increments, the failure
  is classified explicitly as `worker_oom_kill` naming the OOM kill and worker
  count. A worker that exits with a failure status while idle between boots
  fails the search as soon as the exit is seen, with its `exit_status`,
  `exited_while_idle`, and OOM classification kept in
  `worker_utilization.per_worker[]`; the search does not continue on the
  remaining workers. A search left without any live worker fails the same way
  instead of waiting for one.
- **Unanswered live cross-checks**: Each worker request waits for at most the
  smaller of its per-boot timeout multiplied by the chain length and the
  configured `state_search.max_wall_time_s`, measured from request submission.
  The remaining search budget controls admission of work and does not shorten
  an admitted request's allowance. A healthy answer received after that budget
  expires leads to the `max_wall_time_s` search stop. Waiting for an idle worker
  consumes the pending boots' or cross-checks' existing timeouts; the new
  request's allowance starts when a worker accepts it. An unanswered request
  stops the search with the `worker_cross_check_timeout` infrastructure error;
  it counts as an infrastructure error rather than a firmware boot timeout.
  The diagnostic records the worker and request sequence, chain length,
  generation, cut, elapsed wait, process liveness, and stdout/stderr tails.
  The search remains incomplete and the verdict identifies the unanswered
  worker. Requests are not retried.
- **CLI precedence**: Passing an explicit integer `--workers N` on the CLI
  overrides `state_search.workers` from the profile (including `--workers 1` to
  force a serial run). Omitting `--workers` or passing `--workers=profile`
  defers to `state_search.workers` (or `fault_sweep.workers` on ordinary
  sweeps). Passing `--workers=auto` enables memory-aware capping using the
  profile's requested count (if `> 1`) or the CPU-based count. See
  [Memory per worker and `workers: auto`](performance-tuning.md#memory-per-worker-and-workers-auto).
- **Persistent session reuse**: For execute-mode sweeps (both ordinary sweeps
  and `state_search` sweeps with `plan_only: false`, `replay_only: false`,
  unsharded or sharded), Tardigrade automatically reuses one persistent Renode
  process (and its compiled `extra_peripherals`, platform load, and prepared
  multi-phase baseline) across calibration, clean control (with hash bypass
  disabled and validated fail-closed before fault dispatch), and fault batches
  — serving every single-worker batch chunk in one process, acting as Worker 0
  alongside `N - 1` peer workers in concurrent `state_search`, or closing
  cleanly after calibration and control before spawning parallel workers on
  ordinary sweeps. Set `TARDIGRADE_DISABLE_SESSION_REUSE=1` to force separate
  processes for troubleshooting. See
  [Performance and speed tuning](performance-tuning.md).

###### Preflight time budget

The preflight deadline is the remaining `max_wall_time_s` multiplied by an
allowance for each mechanism it may have to boot: `2` for
`block_begin_hook`, `1.25` for `oneshot_address_hooks`, `6` for
`execution_tracing` (so `9.25` for `auto`). The live preflight boot's own wall
timeout of 60 s is multiplied by the allowance of the mechanism in use. The
search budget is then charged the preflight's wall time divided by the
allowances of the mechanisms actually tried, so recorder overhead in the
preflight does not consume the search.

##### How `coverage_guided` ordering and `max_boots_without_new_coverage` work

When `recovery_coverage` is enabled on a `state_search` campaign:

- **Control-boot seeding**: When the execute-mode clean control boot runs before
  the search, its executed `probe_pcs` seed `initial_coverage` (`_seen_coverage`
  and `_seen_signatures`) in `RecoveryStateExplorer`, while
  `_recovery_coverage_seen` starts empty and tracks probe PCs reached across
  recovery cut boots.
- **Generation 1 (first cuts)**: While the calibration frame (`parent is None`)
  is at the head of `_frames`, selected first cuts are expanded and booted in
  their canonical calibration trace order, identical to `breadth_first`.
- **Generation 2 and deeper (`order: coverage_guided`)**: Whenever the pending
  visit queue `_pending` is empty and a parent recovery trace must be chosen
  from `_frames` (`_current_cov_parent is None` or the front frame belongs to a
  different parent), `_select_best_coverage_frame` ranks all frames in `_frames`
  and moves the best parent frame to the front:
  - Frames whose chain length has already reached `max_cuts` receive key
    `(-1,)` so their remaining operations are drained immediately into
    `recovery_operations_excluded_by_max_cuts` without booting.
  - Each expandable parent node tracks `reached_new` (`1` if the parent boot
    hit at least one probe PC not previously in `_seen_coverage`),
    `reached_new_sig` (`1` if the parent boot's full executed PC set had a new
    SHA-256 coverage signature not in `_seen_signatures`),
    `has_new_path` (`1` if `reached_new` or `reached_new_sig`),
    `diverged_from_prior_recovery` (`1` if prior recovery boots existed and the
    parent hit a probe PC not yet in `_recovery_coverage_seen`),
    `signature_productive` (`1` if any parent with the same coverage signature
    has already produced a child boot with `new_coverage_count > 0`),
    `productive_children` (count of this parent's children that reached new
    coverage), and `child_stall` (consecutive booted children of this parent
    with `new_coverage_count == 0`, reset to `0` whenever a child reaches new
    coverage).
  - Parents are grouped into six priority tiers (`0` highest to `5` lowest):
    - **Tier 0**: `has_new_path` and `child_stall == 0`
    - **Tier 1**: `signature_productive` and `child_stall == 0`
    - **Tier 2**: `signature_productive` or `productive_children > 0`
    - **Tier 3**: `has_new_path` (after at least one stalling child and no
      productive child yet)
    - **Tier 4**: `child_stall == 0` (routine parent not yet stalled)
    - **Tier 5**: all remaining parents (`child_stall > 0`, no new path, not
      productive)
  - Within a tier, ties are broken deterministically by the 13-tuple:
    `(tier, -diverged_from_prior_recovery, -reached_new, -reached_new_sig, -sig_unexpanded, -productive_children, child_stall, sig_frequency, min_unit_frequency, -new_coverage_count, children_booted, generation, discovery_ordinal)`,
    where `sig_unexpanded` prefers a coverage signature that has not yet had any
    child booted or completed expansion, `sig_frequency` prefers rarer coverage
    signatures across all boots so far, and `min_unit_frequency` prefers parents
    whose rarest executed basic block has been seen in the fewest boots.
  - Once selected, the parent's recovery trace is expanded operation by
    operation. Candidate states already in `_seen` are recorded as reused
    (`equivalent_chains`) without switching parents; as soon as a candidate
    requires a new recovery boot (`will_boot`), that child is booted, its
    coverage updates the parent's `children_booted`, `productive_children`,
    `child_stall`, `_expanded_signatures`, and `_productive_signatures`, and
    `_current_cov_parent` is cleared so the next step re-ranks all active parent
    frames.
  - If no budget (`max_new_states`, `max_wall_time_s`,
    `max_boots_without_new_coverage`) stops the search early, `coverage_guided`
    visits the exact same set of unique persistent states as `breadth_first`.
- **Coverage plateau stop (`max_boots_without_new_coverage`)**:
  - `_seen_coverage` is seeded with the clean control boot's executed probe PCs
    (when recorded), so a recovery boot that runs only control-path blocks has
    `new_units == 0` and increments `consecutive_boots_without_new_coverage`.
  - After each recovery boot, if `new_units` (executed probe PCs not yet in
    `_seen_coverage`) is non-empty, `consecutive_boots_without_new_coverage`
    resets to `0` and `boots_reaching_new_coverage` increments by `1`; otherwise
    `consecutive_boots_without_new_coverage` increments by `1`. Reused states do
    not boot and do not change the counter.
  - Before booting the next unseen pending candidate (`_needs_boot` is `True`),
    if `consecutive_boots_without_new_coverage >= max_boots_without_new_coverage`,
    the search stops with `stopped_reason: "coverage_plateau"` (already-seen
    candidates at the head of `_pending` can still attach as `equivalent_chains`
    before the next unseen state triggers the stop).
  - The bounded frontier preview counts distinct unseen identities it inspects
    in `states_excluded_by_coverage_plateau`. The counter
    `unexpanded_states_at_coverage_plateau` records the remaining frame count
    when the search stopped. The search summary sets `complete: false`, and the
    report verdict is `INCONCLUSIVE — state search stopped on coverage_plateau`
    (for a merged sharded search via `tardigrade merge-state-search`; an
    unsharded run emits `FAIL — campaign result coverage is incomplete (stopped_reason=coverage_plateau; raise fault_sweep.phase2_fault.state_search.max_boots_without_new_coverage)`).

##### How `best_first` ordering works

An execute-capable profile can select this order with:

```yaml
fault_sweep:
  evaluation_mode: execute
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      order: best_first
```

`best_first` ranks the next eligible cuts from the calibration trace and
available recovery traces together. A high-priority recovery cut can run
before a lower-priority first cut, so the search interleaves generations.
It classifies each cut using the full bus-address span of the traced program
or erase operation. The first matching tier below applies.

1. **Metadata** includes operations overlapping the bootloader region,
   `metadata_fault_regions` (passed to the search as `metadata_regions`),
   `fault_sweep.heuristic.critical_regions`, or inferred slot trailers. The
   search derives trailers from `memory.slots` and `memory.page_size`. It uses
   the last page of a slot larger than two pages and the last quarter of a
   smaller slot of at least four bytes. Without a declared layout, repeated
   writes to the same address and certain jumps between pages also count as
   metadata.
2. **Boundary** includes operations overlapping the inferred region at the
   start of a slot. Erases and operations at the start or end of a page run
   take priority within this tier.
3. **Bulk** covers the remaining operations, with priority for erases,
   operations at the start or end of a page run, and stride samples.

Before every fourth new-state boot, the starvation guard scans the remaining
selected first cuts in calibration trace order until one needs a boot or
none remain. Reusing a state consumes no boot slot.

Without recovery coverage, the scheduler uses the region tiers and observed
child outcomes. It gives lower priority to recovery traces after two
consecutive newly booted children succeed and gives preference to parents
that have produced failures. With recovery coverage, a recovery trace can
also earn priority when its parent reached new probe PCs, had a new coverage
signature, diverged from earlier recovery coverage, or produced children
with new coverage. A child boot that adds no coverage and finds no failure
lowers the priority of further cuts from that trace.

Each [shard](#shards) applies the ranking locally and records cut tiers so
the offline merge can replay `best_first` over the combined evidence. A
checkpoint preserves pending work, coverage and ranking state, and the first-cut guard's position. With
`plan_only: true`, the search uses calibration trace order for its first-cut
boots and computes generation-two sizing as `breadth_first` does, including
shard ownership when configured.

##### How `write_site` ordering works

`write_site` ranks cuts by the code that issued the interrupted operation.
On a log-structured or key-value store the writes land in one region, so
region tiers do not tell cuts apart, and where the recovery boots also run
the same code, coverage does not either. What a cut does to the store
depends on whether it landed in a record append, a sector header, a commit
or a reclaim.

**Site.** The site of a traced program or erase is the function that asked
for it and that function's caller, together with the operation kind. Frames
of the flash driver layer (the same frames the report's call chains mark as
driver frames, extended by the profile's `driver_functions`) are skipped
first, so writes that all leave through one driver routine still separate by
the store function above it. For example, on Zephyr's settings-on-FCB target
the four word writes of a compaction step resolve to
`fcb_flash_write` called from `fcb_append`, from `fcb_append_finish` and from
`fcb_sector_hdr_init`, and to `settings_line_entry_copy` called from
`settings_fcb_save`.

**Where the names come from.** The flash model already records, with each
traced operation, the program counter, link register, stack pointer and up to
256 bytes of stack. The host prepares the ELF symbol table, unwind rules and
executable code from `symbols_elf`, or `bootloader.elf` when no separate symbol
ELF is declared. Renode unwinds the recorded context using those tables:
`.ARM.exidx` or `.debug_frame` when present, and Thumb prologue analysis
otherwise. Write-site naming needs neither DWARF nor frame pointers. An
unreadable ELF or one without function symbols is refused at profile load,
naming `state_search.order: write_site` and the file, followed by the profile's
`requires_build` command when declared. Nothing extra is captured
at trace time and the calibration trace is used as recorded. The emulator
starts no helper program for these lookups. Prepared function data is included
in checkpoint identity and accompanies debug launches and reproducer
reconstruction. Calibration runs and their cache keys exclude this data.

**Fallbacks.** These are applied per operation, and the search never stops
for a missing name:

| Available for the operation | Site used | `cuts_by_resolution` |
| --- | --- | --- |
| Function names from the symbol table | writing function and caller; the caller is empty when unwinding stopped at the writing function, and the outermost driver frame stands in when every unwound frame is a driver frame | `function` |
| No function symbol for the program counter | the operation's program counter and link register | `address` |
| No recorded program counter | one shared site per operation kind, which leaves cuts in trace order | `unknown` |

The link register is the caller's return address only while the driver's
innermost routine is a leaf, so address sites can split or merge callers
that names would not. The search summary reports which case applied.

Unwinding ends where the 256 recorded stack bytes end. A driver stack deeper
than that leaves the caller empty, or leaves only driver frames: on the
Zephyr NVS target behind the SPI NOR model every program is committed from
`gpio_nrfx_port_set_bits_raw` called by `spi_nrfx_transceive`, and with those
listed in `driver_functions` unwinding still ends at `nvs_flash_al_wrt`, so
all programs share one site and the order has nothing to separate them by.

**Ranking.** A cut's *site path* is the site of every cut in its chain: one
site for a first cut, two for a second cut, and so on. The search always
takes the candidate whose site path has led to the fewest recovery boots so
far. The first cut at each new site therefore runs before a second cut at a
site already cut; for later cuts, the first cut at each new site after each
distinct sequence of earlier sites runs before any such sequence is
repeated. Ties go to the shorter chain, then to the earlier occurrence of
the site within its own trace, then to the earlier parent state and
operation. A candidate whose persistent state was already booted costs no
boot and does not count against its site path.

With three sites in the calibration trace and three in each recovery trace,
the first three boots are one first cut per site, the next boots are one
second cut per (first site, second site) pair, and only then does a site or
pair get a second boot. Generations interleave: a second cut at a new pair
runs before a first cut at a site that was already cut.

**What stays the same.** A search that runs to completion evaluates the same
persistent states as `breadth_first` and reports the same operation and
state counts. Address ranges, fault-type filters, `max_cuts`,
`max_new_states`, `max_wall_time_s`, `max_boots_without_new_coverage`, live
cross-checks, the chain corpus and checkpoint resume apply as for the other
orders. `plan_only: true` sizes the search in calibration trace order. No
recovery coverage is required, and coverage does not influence the ranking.

**Last-generation states.** A state reached by a chain of `max_cuts` cuts
is booted without operation tracing, and under this order such a chain can
come up before a shorter chain to the same state. Two rules keep the result
equal to `breadth_first`:

- When the state is also the state of a selected first cut that has not been
  taken, the search boots it as that first cut, which records its recovery
  trace in the same boot. This is the usual case on a store whose recovery
  redoes the interrupted writes. The deeper chain is reported as an
  equivalent chain, and the boot counts for the site path that was ranked.
  The summary counts these as `booted_as_first_cut`. The first-cut states
  are computed once for this, for up to 65536 selected first cuts.
- Otherwise, when a shorter chain later reaches a state that was first
  booted at the last generation, the search boots that state once more to
  record the trace its further cuts come from. The summary counts these as
  `trace_reboots`; the result keeps the first boot's verdict with a
  `trace_reboot` note saying whether the second boot's outcome matched. Such
  a boot adds no state: it is not counted in `states_booted` or against
  `max_new_states`, only against `max_wall_time_s`.

**Shards.** With `shard_count` above 1, every shard first boots the same
distinct first-cut states so it has the same recovery traces. It ranks the
generation-two cuts from that common evidence, distributes newly encountered
state identities round-robin, and preserves rank order within its assigned
slice. This puts early site paths on different shards instead of collecting
them on one runner. The checkpoint retains the common partition cursor,
owners, pending assigned cuts, and merge evidence. Resuming with another
order, shard count, or shard index is refused by the checkpoint input checks.
The offline merger validates the partition and replays `write_site` over the
union, so a complete merge has the unsharded state and outcome sets.

**Report.** Each cut in a result's chain carries `write_site` (function and
caller) when names were resolved. The search summary adds:

```json
"write_site": {
  "resolver": "symbol_table",
  "cuts_taken": 18,
  "cuts_by_resolution": { "function": 18, "address": 0, "unknown": 0 },
  "site_paths_cut": 9,
  "booted_as_first_cut": 1,
  "trace_reboots": 0
}
```

`resolver` is `symbol_table` when the prepared data was queried and
`not_started` when no traced operation had a program counter. Unavailable or
malformed prepared data stops the run with an infrastructure error and records
`unavailable` with a `reason`.
`cuts_taken` counts candidates ranked, including those that reused a state;
`site_paths_cut` counts distinct site paths that led to a boot.

```yaml
fault_sweep:
  evaluation_mode: execute
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      order: write_site
      first_cuts: { mode: all }
```

Because first cuts no longer have to finish before second cuts start,
`first_cuts: { mode: all }` is practical under a boot or wall-time limit.

**Example.** `profiles/zephyr_settings_fcb_internal_two_cut_write_site.yaml`
and `profiles/zephyr_settings_fcb_internal_two_cut_breadth_first.yaml` run
the same two-cut search over all 56 programs of the Zephyr settings-on-FCB
compaction workload, limited to 100 recovery boots. Run to completion the
search has 984 states in three outcome classes. One of those states is a
class of its own: a cut in `fcb_sector_hdr_init` during the update followed
by a cut in the same function during recovery loses acknowledged records
without resurrecting a deleted key. `write_site` boots that state 54th;
`breadth_first` boots it 702nd, so it does not reach it within the limit.
In the same search run to completion, `best_first` boots it 954th and
`coverage_guided`, recording coverage over the whole text section, 73rd.

The order helps when outcome classes change with the site. It does not help
when the boundary lies inside one site: in the MCUboot swap-move search of
`profiles/mcuboot_pr3011_move_broken_state_search.yaml` the first of the four
magic words written by `boot_write_magic` from `fixup_revert` recovers and
the other three do not, and every order reaches the failing class within
one boot of the others.

##### Merging across multi-cycle boots, resumed searches, and shards

- **Multi-cycle boots (`boot_cycles > 1`)**: For a point with follow-up boot
  cycles, `_attach_result_recovery_coverage` unions `executed_pcs` across cycle
  0 and all follow-up cycles and sums `setup_overhead_s`, `callback_overhead_s`,
  `teardown_overhead_s`, `recording_overhead_s`, `boot_wall_time_s`, and
  `boots_recorded`.
- **Resumed searches (`--resume-state-search`)**: When a state search writes a
  checkpoint, `coverage_state` persists `seen_coverage`,
  `recovery_coverage_seen`, `unit_first_boot`, `unit_boot_count`,
  `seen_signatures`, `signature_boot_count`, `expanded_signatures`,
  `productive_signatures`, `parent_cov`,
  `consecutive_boots_without_new_coverage`, `discovery_counter`, and
  `current_cov_parent`. Resuming restores this state alongside the pending
  frontier so `coverage_guided` parent ranking, plateau counting, and final
  coverage attribution match an uninterrupted search with the combined budget.
- **Sharded searches (`shard_count` / `shard_index` and `merge-state-search`)**:
  Each shard report stores `recovery_coverage_scope` in
  `state_search_shard.report_context` and per-boot `recovery_coverage` on its
  `runtime_sweep_results`. Offline merging (`scripts/merge_state_search.py`)
  verifies that all shards agree on `order` and
  `max_boots_without_new_coverage`, seeds `initial_coverage` from the control
  row's `executed_pcs`, replays the search over the union of recorded edges in
  the configured order, and recomputes global `recovery_coverage` in the
  merged visit order. For `write_site`, the recorded edges retain site names
  (or address fallbacks) and the common partition rank, allowing the replay to
  use the same site-path priorities while validating the partition. In
  `summarize_recovery_coverage`, state-search result rows are ordered by
  `state_search_summary.coverage_by_boot` (`boot_index`) before computing
  `first_reached_by` and `coverage_by_boot`, so first-hit attribution always
  reflects actual discovery order even when rows are later sorted by fault
  point. (For direct Python batch merging via
  `merge_sharded_coverage_results(shard_batches, scope, control_results=())`,
  batches are ordered by `shard_index`, duplicate `state_identity` rows are
  deduplicated with later paths appended to `equivalent_chains`, and the
  recomputed report includes `recovery_coverage.sharding` with `shards_merged`,
  `states_deduplicated_across_shards`, and `merged_cut_boots`.)

##### Report section fields and annotated excerpt

When enabled, the aggregated coverage report is attached at both top-level
`recovery_coverage` and `summary.runtime_sweep.recovery_coverage`, while each
booted point in `runtime_sweep_results[]` carries its per-boot
`recovery_coverage` record (and `signals.recovery_coverage_blocks` /
`signals.recovery_coverage_overhead_s`, plus `recovery_state_search.coverage` on
state-search rows).

Top-level `recovery_coverage` fields:

- `enabled` (`bool`), `mechanism` (`str`, the mechanism that recorded the
  cut boots), `requested_mechanism` (`str`), `mechanism_selection` (present
  when the parity check ran), `granularity`
  (`"function_and_line"` or `"function_only"`), `line_info_available` (`bool`),
  and `line_info_notice` (`str` or `null`).
- `configured_scope`: echo of configured `functions`, `source_files`, and
  `address_ranges` (`[{start, end}]` formatted as `0xXXXXXXXX`), plus resolved
  sizing totals `total_probe_pcs`, `total_basic_blocks`, `total_functions`, and
  `total_lines`.
- `control_recorded` (`bool`): whether the clean control boot recorded coverage.
- `cut_boots_recorded` (`int`): number of fault-injected recovery boots with
  coverage records.
- `basic_block_summary`: `total`, `executed_by_control_count`,
  `executed_by_cut_count`, `executed_only_under_cut_count` (probe PCs hit by at
  least one cut boot but not by the clean control boot), and
  `never_executed_by_cut_count` (`total - executed_by_cut_count`).
- `function_summary`: `total`, `executed_by_control_count`,
  `executed_by_cut_count`, `executed_only_under_cut_count`,
  `never_executed_by_cut_count`, `never_executed_count` (never executed by
  either control or any cut boot), `executed_by_control` (list of function
  `id`s), `executed_only_under_cut` (list of
  `{function, start_address, first_reached_by}`), and `never_executed_by_cut`
  (list of function `id`s).
- `line_summary` (`null` when `line_info_available` is `false`): same counts and
  lists at DWARF source-line granularity (`executed_only_under_cut` entries have
  `{line_id, file, line, function, first_reached_by}`).
- `functions[]`: per-function entries containing `id`, `name`, `start_address`,
  `end_address`, `size_bytes`, `status` and `classification`
  (`"executed_by_control"`, `"executed_only_under_cut"`, or
  `"never_executed_by_cut"`), `cut_status` (`"executed_only_under_cut"`,
  `"executed_by_control_and_cut"`, `"executed_by_control_only"`, or
  `"never_executed"`), boolean flags (`executed_by_control`, `executed_by_cut`,
  `executed_only_under_cut`, `never_executed_by_cut`), `cut_execution_count`
  (maximum number of cut boots that hit any basic block in the function),
  `first_reached_by` (point/state descriptor of the first cut boot that entered
  the function, or `null`), `first_cut_only_block_reached_by` (descriptor of the
  first cut boot that hit a basic block inside the function that the clean
  control boot did not execute, or `null`), basic-block counts
  (`total_basic_blocks`, `control_basic_blocks`, `cut_basic_blocks`,
  `cut_only_basic_blocks`, `uncovered_basic_blocks`), and
  `uncovered_block_addresses` (`0xXXXXXXXX` leader addresses of basic blocks in
  the function never executed by any cut boot).
- `lines[]` (`[]` when `line_info_available` is `false`): per-line entries with
  `id` (`file:line`), `file`, `line`, `function`, `functions`, `start_address`,
  `end_address`, `status`, `classification`, `cut_status`, boolean flags,
  `cut_execution_count`, and `first_reached_by`.
- `coverage_by_boot[]`: one entry per cut boot in visit order (`boot_index`
  starting at `1`, `label`, `kind` (`"state"` or `"point"`), `fault_at`,
  `fault_type`, `operation_kind`, `boot_executed_units`, `new_units` (relative
  to the clean control boot plus prior cut boots when `state_search` ran,
  matching the plateau counter's baseline; relative to prior cut boots on
  ordinary sweeps), `cumulative_units`, `cumulative_functions`,
  `cumulative_lines` when line info is available,
  `consecutive_boots_without_new_coverage`, `state_identity` / `generation` /
  `chain` on state-search runs, and `recording_overhead_s`).
- `boots_reaching_new_coverage` (`int`) and
  `max_consecutive_boots_without_new_coverage` (`int`) across the cut-boot
  sequence.
- `recording_overhead`: `mechanism`, `boots_measured` (control + cut boots with
  timing samples), `total_recording_overhead_s`, `mean_recording_overhead_s`,
  `max_recording_overhead_s`, `mean_boot_emulation_s`, and `overhead_ratio`
  (`mean_recording_overhead_s / mean_boot_emulation_s`).
- `state_search` (present when `recovery_state_search` ran): echoes `order`,
  `max_boots_without_new_coverage`, `stopped_reason`, `states_booted`,
  `coverage_units_reached`, `boots_reaching_new_coverage`, and
  `states_excluded_by_coverage_plateau`. Includes `frontier_projection` when
  the frontier preview was partial.

Annotated excerpt from a real run of
`examples/phase2_mram_parity/profile_state_search_coverage.yaml`, recorded
with `oneshot_address_hooks` before the parity check existed. The same profile
now selects `block_begin_hook`, adds `requested_mechanism` and
`mechanism_selection`, and names the mechanism in each `coverage_by_boot`
entry:

```jsonc
{
  "recovery_coverage": {
    "enabled": true,
    "mechanism": "oneshot_address_hooks",
    "granularity": "function_and_line",          // DWARF .debug_line is present in firmware.elf
    "line_info_available": true,
    "line_info_notice": null,
    "configured_scope": {
      "address_ranges": [],
      "functions": ["Reset_Handler", "HardFault_Handler"],
      "source_files": [],
      "total_basic_blocks": 14,                  // 1 block in HardFault_Handler + 13 in Reset_Handler
      "total_functions": 2,
      "total_lines": 19,
      "total_probe_pcs": 14
    },
    "control_recorded": true,
    "cut_boots_recorded": 4,                     // 4 unique persistent states booted across generations 1..2
    "basic_block_summary": {
      "total": 14,
      "executed_by_control_count": 9,            // Clean control boot hits 9 of 13 blocks in Reset_Handler
      "executed_by_cut_count": 10,               // Recovery boots hit 9 blocks in Reset_Handler + 1 in HardFault_Handler
      "executed_only_under_cut_count": 2,        // 0x10000014 (HardFault_Handler) and 0x1000006C (repair branch)
      "never_executed_by_cut_count": 4           // 4 blocks in Reset_Handler never executed during recovery boots
    },
    "function_summary": {
      "total": 2,
      "executed_by_control_count": 1,
      "executed_by_cut_count": 2,
      "executed_only_under_cut_count": 1,
      "never_executed_by_cut_count": 0,
      "never_executed_count": 0,
      "executed_by_control": ["Reset_Handler"],
      "executed_only_under_cut": [
        {
          "function": "HardFault_Handler",       // Reached only when reading an uncorrectable MRAM word under cut
          "start_address": "0x10000014",
          "first_reached_by": {
            "boot_index": 1,
            "chain": "write[0]@0x10100100",
            "fault_at": 0,
            "fault_type": "rs",
            "generation": 1,
            "kind": "state",
            "label": "write[0]@0x10100100",
            "operation_kind": "program",
            "state_identity": "20d4e2b8d5f9742aa0643fe8f9777ccfaa8bc782e707537badef22fa78f1083c"
          }
        }
      ],
      "never_executed_by_cut": []
    },
    "functions": [
      {
        "id": "HardFault_Handler",
        "name": "HardFault_Handler",
        "start_address": "0x10000014",
        "end_address": "0x10000022",
        "size_bytes": 14,
        "status": "executed_only_under_cut",
        "cut_status": "executed_only_under_cut",
        "cut_execution_count": 4,
        "total_basic_blocks": 1,
        "control_basic_blocks": 0,
        "cut_basic_blocks": 1,
        "cut_only_basic_blocks": 1,
        "uncovered_basic_blocks": 0,
        "uncovered_block_addresses": []
      },
      {
        "id": "Reset_Handler",
        "name": "Reset_Handler",
        "start_address": "0x10000024",
        "end_address": "0x100000EC",
        "size_bytes": 200,
        "status": "executed_by_control",
        "cut_status": "executed_by_control_and_cut",
        "cut_execution_count": 4,
        "total_basic_blocks": 13,
        "control_basic_blocks": 9,
        "cut_basic_blocks": 9,
        "cut_only_basic_blocks": 1,              // Repair block 0x1000006C ran only on cut boots
        "uncovered_basic_blocks": 4,
        "uncovered_block_addresses": [
          "0x1000003C",                          // Initial update-request branch (only runs in Phase 1 / control)
          "0x10000092",                          // HOOK_ADDRESS second-word check
          "0x10000098",                          // HOOK_SEEN_MARKER store branch
          "0x100000AA"                           // Trailing alignment nop after infinite wfi loop
        ]
      }
    ],
    "coverage_by_boot": [
      {
        "boot_index": 1,
        "chain": "write[0]@0x10100100",
        "generation": 1,
        "boot_executed_units": 9,
        "new_units": 9,
        "cumulative_units": 9,
        "cumulative_functions": 2,
        "cumulative_lines": 15,
        "consecutive_boots_without_new_coverage": 0,
        "recording_overhead_s": 0.021141
      },
      {
        "boot_index": 2,
        "chain": "write[2]@0x10100108",
        "generation": 1,
        "boot_executed_units": 9,
        "new_units": 0,
        "cumulative_units": 9,
        "cumulative_functions": 2,
        "cumulative_lines": 15,
        "consecutive_boots_without_new_coverage": 1,
        "recording_overhead_s": 0.002609
      },
      {
        "boot_index": 3,
        "chain": "write[0]@0x10100100 -> write[3]@0x10100108",
        "generation": 2,
        "boot_executed_units": 10,
        "new_units": 1,                          // Reaches 0x10000064 when first word matches and second word is torn
        "cumulative_units": 10,
        "cumulative_functions": 2,
        "cumulative_lines": 15,
        "consecutive_boots_without_new_coverage": 0,
        "recording_overhead_s": 0.002342
      },
      {
        "boot_index": 4,
        "chain": "write[2]@0x10100108 -> write[0]@0x10100100",
        "generation": 2,
        "boot_executed_units": 9,
        "new_units": 0,
        "cumulative_units": 10,
        "cumulative_functions": 2,
        "cumulative_lines": 15,
        "consecutive_boots_without_new_coverage": 1,
        "recording_overhead_s": 0.002373
      }
    ],
    "boots_reaching_new_coverage": 2,
    "max_consecutive_boots_without_new_coverage": 1,
    "recording_overhead": {
      "mechanism": "oneshot_address_hooks",
      "boots_measured": 5,                       // 1 control boot + 4 unique state-search cut boots
      "total_recording_overhead_s": 0.044937,
      "mean_recording_overhead_s": 0.008987,
      "max_recording_overhead_s": 0.021141,
      "mean_boot_emulation_s": 0.157413,
      "overhead_ratio": 0.057094
    },
    "state_search": {
      "order": "coverage_guided",
      "max_boots_without_new_coverage": 4,
      "stopped_reason": "complete",
      "states_booted": 4,
      "coverage_units_reached": 10,
      "boots_reaching_new_coverage": 2,
      "states_excluded_by_coverage_plateau": 0
    }
  }
}
```

##### Limits and run-time cost

- **What recovery coverage does not measure**:
  - It measures basic-block entry execution (`probe_pcs`) within the configured
    scope during the clean control boot and fault-injected recovery boots. It
    does not record Phase 1 pre-cut execution (the initial update boot before
    power loss), calibration runs, or `evaluation_mode: state` runs (which
    are refused). Live cross-check boots run with the recorder installed, so
    that they execute like the computed boots they are compared with, but
    their coverage is not reported.
  - It records basic-block reachability, not branch-condition/edge/MC-DC
    coverage, path coverage, or data-value coverage.
  - Because `oneshot_address_hooks` disarms each basic-block hook on its first
    hit in a boot, `cut_execution_count` counts how many distinct *cut boots*
    executed a block, function, or line, not the intra-boot loop iteration
    count.
  - Reused states in `state_search` that hit the verdict cache do not boot the
    CPU again and do not add entries to `coverage_by_boot`.
  - Code outside the configured `functions`, `source_files`, and
    `address_ranges` is ignored. When `bootloader.elf` lacks DWARF
    `.debug_line`, source-line coverage (`lines`, `line_summary`) is unavailable
    and the report falls back to `granularity: "function_only"`.
  - Recorder-specific fidelity limits and measured costs are listed in the
    mechanism table above.
- **Run-time cost**:
  - At profile load time, `build_recovery_coverage_scope` parses `.symtab`,
    DWARF `.debug_line`, and disassembles the active intervals once.
  - At runtime on `examples/phase2_mram_parity/profile_state_search_coverage.yaml`
    (14 probe PCs, 5 measured boots: 1 control + 4 recovery states), the
    per-mechanism costs are listed in the table above.
  - For `oneshot_address_hooks`, per-boot hook setup and teardown scale with
    `total_probe_pcs`; scoping `functions`, `source_files`, or `address_ranges`
    to the bootloader's recovery path keeps the hook count and overhead low.

### Multi-fault sweeps

Test compound failures (two sequential faults):

```yaml
fault_sweep:
  multi_fault:
    enabled: true
    max_faults_per_run: 2
    strategy: pairwise_interesting
    max_pairs: 5000
```

Gotcha: `pairwise_interesting` is seeded by the issue-producing points from the
preceding single-fault sweep. If the single-fault campaign finds no interesting
points, the default fallback is `boundary_pairs`, which still exercises the
multi-fault runtime path using boundary points from the original sweep.

Each stage runs as the fault type of the single-fault result that selected its
point, so a sweep over `[bit_corruption, interrupted_erase]` plans sequences
such as `mf:5@b:30@e`: a bit corruption at write 5, then an interrupted erase
at erase 30 of the recovery boot. A bare index is a power-loss stage. A point
flagged by several fault types yields one sequence per type combination,
capped at `max_pairs`. Explicit `sequences` name no type and run as power
loss.

Before requesting a sequence, the audit measures each stage's programs and
erases after its preceding cut prefix. Each distinct prefix costs one run of
that prefix and an unfaulted stage; sequences sharing a prefix reuse its
counts only when the prefix's indices, fault types and torn-word outcome,
evaluation mode, phase and baseline are identical. Only completed, uncapped
stage measurements supply planning bounds. Calibration, clean controls and
single-cut recovery observations do not establish this equivalence; their
counts are measured separately for the sequence. The empty prefix costs one
complete, unfaulted initial stage, even when calibration used a shorter
write range. Measurements sharing an identical prefix and context within an
audit use the cached result. A sequence's measurement draws its torn-word
outcome at the sequence's first index.
`signals.<phase>_operation_counts` records the observed `program` and `erase`
counts alongside the stop reason for inspection; these observations do not
supply stage bounds.
Generated later-stage indices are bounded by the smaller of the
measured count and their selected first-stage operation domain. Write and
erase domains have separate caps. Duplicate sequences produced by
that bound are requested once. `--quick` seed points are bounded by these
measurements too. The plan report records `stage`, `prefix`, `operation`,
`measured`, `cap`, and `planned_range` in
`summary.multi_fault_plan.diagnostics.secondary_stage_bounds`.

An explicit sequence index outside its stage's measured range is refused
with the stage number, operation, index, and count. Counts depend on runtime
execution, so profile loading cannot decide this: the first stage is checked
after measuring the unfaulted initial stage, and later stages are checked
after measuring their prefixes. Explicit indices ignore the generated-plan
cap. A missed cut during execution remains an incomplete sequence; it is not
retried at another index. An explanation-only plan lists candidates without
executing these measurements.

On a controller-backed NVM profile with state evaluation, each power-loss
stage uses the same modeled staging-to-exec copy as the main sweep. Its
range comes from a complete copy after the preceding modeled cuts. This
measurement performs the copy without starting a CPU boot.
The effective `--evaluation-mode` applies to both measurements and sequences.

Supported stage types are `power_loss` (including the `swap_progress` and
`security_state_erase` selectors), `bit_corruption`, `silent_write_failure`,
`driver_error`, `rc_injection`, `write_disturb`, `wear_leveling_corruption`,
`write_rejection`, `interrupted_erase`, `multi_sector_atomicity`, and
`read_bit_flip`. `read_bit_flip` stages need a read-intercepting backend and
`read_fault_config.target_regions`, `rc_injection` stages need the configured return
symbols, and erase stages need a backend with page erases. A stage that cannot
be applied (for example `instruction_skip`, or `read_bit_flip` on a fast-path
backend) fails its sequence as an `infra_error` whose `error` names the stage
and type, for example `multi-fault stage 2 (instruction_skip) at fault index
9: fault type is not supported in a multi-fault stage`. It is never re-run as
power loss. Each result's `per_fault_states` records every stage's
`fault_type` and `outcome` (`injected`, `not_injected`, `unsupported`, or
`not_run`).

Reference smoke profiles:

- `profiles/mcuboot_head_move_nrf52_revert_phase2fault_selftest.yaml`
- `profiles/mcuboot_head_move_nrf52_upgrade_multifault_selftest.yaml`

### Initial states

Expand one profile into multiple sweep runs with different starting conditions:

```yaml
initial_states:
  - name: fresh_upgrade
    update_trigger:
      type: mcuboot_trailer_magic
      slot: staging
  - name: pending_revert
    update_trigger:
      type: mcuboot_trailer_magic
      slot: exec
      copy_done: 1
```

The [seeded initial-state example](../examples/seeded_initial_states/README.md)
runs the same three explicitly configured cuts for five starting states
and records the child verdicts in `initial_state_results`.

### Extra peripherals

Load custom Renode C# peripherals (e.g., flash controllers with non-standard behavior):

```yaml
extra_peripherals:
  - peripherals/STM32H7FlashController.cs
```

Third-party C# storage and bus peripherals loaded through `extra_peripherals` receive `Reset()` whenever the guest firmware triggers a software reset such as `SYSRESETREQ` during an active run, and again when `run_runtime_fault_sweep.py` issues `machine Reset` between runs or before Phase 2 recovery. In `Reset()`, external models must clear volatile controller registers, command state machines, status flags, and one-shot fault latches, while preserving durable backing storage.

External fault-injectable models that implement `ITardigradeFaultInjectable` or expose write counters to `run_runtime_fault_sweep.py` should also expose `bool PreserveCountersAcrossReset { get; set; }`. `run_runtime_fault_sweep.py` sets `PreserveCountersAcrossReset = true` during active calibration and fault runs so `Reset()` keeps `TotalWordWrites`, `TotalPageErases`, write traces, shadow buffers, and an already-activated `TrackingStartAddress` state across a firmware-initiated reset while no fault has fired and `TrackingStopAddress` has not been hit. Before issuing its own `machine Reset` for cold-reset preparation or Phase 2 recovery, `run_runtime_fault_sweep.py` sets `PreserveCountersAcrossReset = false` and zeroes counters and traces so the next boot starts cleanly.

MRAM trace replay and recovery-state search require a complete persistent
snapshot at a deferred tracking boundary. First-cut state accounting also uses
the snapshot when available. Live execute sweeps can use an exact program
trace without these members. A snapshot-capable backend captures the following
together when tracking starts, before the first tracked operation:

- `bool TrackingBaseSnapshotAvailable` indicates that the gate was reached
  and the snapshot was captured.
- `byte[] TrackingBaseSnapshot` contains the bytes of the entire MRAM region.
- `int TrackingBaseSnapshotSize` gives the number of captured bytes and must
  match the backend's `Size` when the snapshot is available.
- `string TrackingBaseUncorrectableWordsToString()` enumerates the
  uncorrectable program units at that same boundary, using the backend's
  uncorrectable-word table format with region-relative byte offsets.

#### Standalone-compatible custom memory models with `CustomMemoryFaultTracker`

Custom `extra_peripherals` storage models that must also compile and run in
non-Tardigrade Renode test suites do **not** need a compile-time dependency on
`peripherals/ITardigradeFaultInjectable.cs`. Instead, attach Tardigrade's
built-in `Miscellaneous.CustomMemoryFaultTracker` sidecar (loaded automatically
by Tardigrade during audits) to your standalone peripheral via
`TargetPeripheral` in an audit overlay `.repl`:

```text
using "my_standalone_platform.repl"

mramTracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000
    TargetPeripheral: customMem
    FlashBaseAddress: 0x10100000
    FlashSize: 0x10000
    ProgramUnitSize: 16
    EraseFill: 0xFF
```

The standalone peripheral only needs standard `System` delegate properties or
CLR events (zero Tardigrade types):

- **Backing bytes**: `RawReadBytes(long, int)` / `RawWriteBytes(long, byte[], int, int)` (or standard `ReadBytes`/`WriteBytes` or `IBytePeripheral` `ReadByte`/`WriteByte`) plus `Size` (`IKnownSize`).
- **Reads**: `Action<long, int, bool> ReadHook` (or `Action<long, int> ReadHook`, or `event Action<long, int, bool> MemoryRead`). The `bool` flag requests an unmasked read (`PersistentReadSetTracker.RecordUnmaskedRead`) for pre-erase / ECC-check accesses that depend on storage state prior to a same-operation overwrite.
- **Programs**: `ProgramHook` (or `ProgramWithStatusHook` / `ProgramSpanHook`) supporting `Func<long, byte[], byte[], byte[]>`, 2-tuple `(effectiveBytes, completed)` (`Tuple<byte[], bool>` / `ValueTuple<byte[], bool>`), 3-tuple `(effectiveBytes, completed, rewrittenUnits)` (`Tuple<byte[], bool, bool[]>` / `ValueTuple<byte[], bool, bool[]>`) where `rewrittenUnits` has one boolean per aligned `ProgramUnitSize` unit covered (`true` when written/cleared, including identical-byte `"programmed"`/`"erased"` cuts; `false` when untouched, rejected, or skipped after an earlier unit's power cut), or offset-returning `(effectiveOffset, effectiveBytes)`, `(effectiveOffset, effectiveBytes, completed)`, and `(effectiveOffset, effectiveBytes, completed, rewrittenUnits)` tuples (`ValueTuple`/`Tuple`) that return the aligned span when a sub-unit torn fault alters bytes outside the requested slice; or `event Action<long, byte[], byte[]> WordProgrammed`. When a sub-unit write triggers a torn-word fault that modifies outer bytes of the `ProgramUnitSize` unit (`erased`, `half`, `half_retain`, etc.), slice-returning hooks automatically synchronize the outer bytes via the target's raw write delegate (`RawWriteBytes`/`WriteBytes`/`WriteByte`) so live backing storage matches `LastFaultPostFaultBytes` and the fault snapshot; targets without a raw write delegate log a warning (`SubUnitOuterSyncWarnings`) and should either pass whole `ProgramUnitSize` units or bind an offset-returning `ProgramHook`.
- **Erases**: `EraseHook` (or `EraseWithStatusHook`) supporting `Func<long, int, byte[], byte[]>`, 2-tuple `(effectiveBytes, completed)`, or 3-tuple `(effectiveBytes, completed, rewrittenUnits)` (`Tuple<byte[], bool, bool[]>` / `ValueTuple<byte[], bool, bool[]>`) with per-unit flags matching erased vs. untouched units across partial and full erase cuts; or `event Action<long, int, byte[]> BlockErased`.
- **Uncorrectable reads (optional)**: `Func<long, int, bool> UncorrectableReadHook` (if omitted, `ReadHook` automatically raises a CPU bus error on uncorrectable words).

`CustomMemoryFaultTracker` provides the full `ITardigradeFaultInjectable`,
`MramTornWordMode` (`untouched`, `erased`, `half`, `half_retain`, `programmed`,
`uncorrectable`, `corrupted` using Tardigrade's canonical 32-bit LCG PRNG),
`PersistentReadObserver`, `PersistentReadSetTracker` (with `blindWriteMask`),
`RecoveryTraceTimes`, `DrainProgramTraceContexts()`, tracking start/stop
boundaries, uncorrectable-word maps, and tlib-safe deferred power-loss CPU
halting (`ExecuteInNearestSyncedState`).

For any storage backend exposing `CutCpu`, `HaltOnCut`, `TraceWrites`, or
`TraceWritePc` (including `CustomMemoryFaultTracker` and standalone custom
models), `run_runtime_fault_sweep.py` automatically wires `CutCpu` to the
target CPU and enables `HaltOnCut`, `TraceWrites`, and `TraceWritePc` across
calibration, Phase 1, and Phase 2 boots without setup-script glue.

#### Opting custom `extra_peripherals` NVM models directly into first-read observation and read-set reuse

`boot_time_breakdown.first_persistent_read`, `state_search.snapshot_start`, and
`state_search.read_set_reuse` discover read-observation support on the active
NVM peripheral through duck-typed C# members built on `PersistentReadObserver`
and `PersistentReadSetTracker` from `peripherals/ITardigradeFaultInjectable.cs`.
Custom models loaded through `extra_peripherals` (for example,
`CustomNvmModel.cs`) can opt in by exposing the following minimal contract:

1. **First-read observation (`boot_time_breakdown` and `snapshot_start`)**:
   - `public PersistentReadObserver ReadObserver => readObserver;`
   - `public void BeginFirstReadObservation(ICPU cpu = null)`: call
     `readObserver.Begin(machine)`, `readObserver.CaptureStartInstructions(cpu)`,
     and for memory-mapped XIP devices check
     `PersistentReadObserver.TryRecordXipAtPc(readObserver, cpu, baseAddress, size)`
     before installing any read hook needed to observe CPU reads.
   - `public void StopFirstReadObservation()`: call `readObserver.Stop()` and
     remove any temporary read hook when no longer needed.
   - On every CPU read of persistent memory while
     `readObserver.Enabled && !readObserver.Observed`, call
     `readObserver.Record(offset, busAddress, width, pc, operation, cpu)` (or
     `PersistentReadObserver.TryRecordMemoryAccessRead(...)`).
2. **Exact read-set tracking (`state_search.read_set_reuse`)**:
   - `public PersistentReadSetTracker ReadSetTracker => readSetTracker;`
   - `public void BeginReadSetTracking(ICPU cpu = null)`: call
     `readSetTracker.Begin(Size)` and install any read hook needed so every CPU
     read and write to persistent memory is reported. If the device uses a
     direct `MappedMemory` backing that bypasses read hooks on instruction
     fetches, call `readSetTracker.MarkIncomplete("mapped_memory_xip_unobserved")`
     whenever `cpu.PC` or an `InsnFetch` falls inside the observed range
     (`readSetTracker.OverlapsObservedRange(offset, width)`).
   - `public void StopReadSetTracking(ICPU cpu = null)`: perform any final PC
     check, call `readSetTracker.Stop()`, and remove temporary hooks.
   - On every CPU read while `readSetTracker.Enabled && readSetTracker.Complete`,
     call `readSetTracker.RecordRead(offset, width)`. On every write or erase,
     call `readSetTracker.RecordWrite(offset, length, readModifyWrite)` or
     `readSetTracker.RecordPartialUnitWrite(unitOffset, unitSize, writeStart, writeLength)`
     (respecting `readSetTracker.TrackPartialUnitSiblingReads`, which the
     harness sets before each boot).
3. **Persistent-range scoping (automatic via `PersistentReadObserver` / `PersistentReadSetTracker`)**:
   - The harness calls `SetObservedRanges(spec)` / `ClearObservedRanges()`
     directly on `ReadObserver` and `ReadSetTracker` before each boot whenever
     `memory.persistent_ranges` (or XIP-disjoint `state_search.address_ranges`)
     is active. Both helpers persist their configured ranges across `Begin()` /
     `Stop()` calls, automatically filter reads outside the declared ranges,
     and mark the read set incomplete (`write_outside_observed_persistent_ranges`)
     if a write lands outside them.

Minimal skeleton for a custom `extra_peripherals` NVM peripheral:

```csharp
public PersistentReadObserver ReadObserver => readObserver;
public PersistentReadSetTracker ReadSetTracker => readSetTracker;
private readonly PersistentReadObserver readObserver = new PersistentReadObserver();
private readonly PersistentReadSetTracker readSetTracker = new PersistentReadSetTracker();

public void BeginFirstReadObservation(ICPU cpu = null)
{
    readObserver.Begin(machine);
    readObserver.CaptureStartInstructions(cpu);
    // For memory-mapped devices, also check XIP at reset PC:
    // PersistentReadObserver.TryRecordXipAtPc(readObserver, cpu, baseAddress, size);
}

public void StopFirstReadObservation() => readObserver.Stop();

public void BeginReadSetTracking(ICPU cpu = null) => readSetTracker.Begin(Size);
public void StopReadSetTracking(ICPU cpu = null) => readSetTracker.Stop();
```

During `Reset()`, preserve `ReadObserver` and `ReadSetTracker` observed ranges
just as durable backing storage is preserved.

### NVM controller

For MRAM platforms with a separate command-register controller:

<!-- docs-test: context=generic_nvm_ctrl_platform -->
```yaml
nvm_controller: nvm_ctrl
```

Enables `command_drop` fault type on MRAM paths.

### OTP peripheral

For platforms with one-time-programmable fuse memory (anti-rollback counters, security fuses):

<!-- docs-test: context=otp_platform -->
```yaml
otp_peripheral: sysbus.otp
```

Enables the OTP fault types (`otp_partial_program`, `otp_stuck_bit`, `otp_read_disturb`, `otp_overblow`, `otp_blow_nop`). Requires the `OTPMemory.cs` peripheral on the platform. See [`docs/otp-backend.md`](otp-backend.md) for the OTP fault model.

### I2C fault injection

For platforms with I2C-attached secure elements (e.g., ATECC608 for ECDSA signature verification):

<!-- docs-test: context=i2c_platform -->
```yaml
fault_sweep:
  fault_types: [power_loss, i2c_nack, i2c_timeout]
  i2c_fault_config:
    peripheral_name: sysbus.i2c_proxy
    target_address: 0x60
    fault_types: [i2c_nack, i2c_timeout]
```

`peripheral_name` is the sysbus name of the `I2CFaultProxy.cs` peripheral. `target_address` is the 7-bit I2C address of the device to fault (0-127). The proxy intercepts I2C transactions to the target and injects the configured fault types. See [`docs/i2c-fault-model.md`](i2c-fault-model.md) for the I2C fault model.

### Success criteria overrides

Override success criteria for specific fault types. Useful when certain fault classes are expected to produce different outcomes:

```yaml
success_criteria_overrides:
  bit_corruption:
    vtor_in_slot: any
  i2c_nack:
    vtor_in_slot: exec
```

Each key is a fault type name; the value is a partial success criteria dict that overrides the top-level `success_criteria` for that fault type.

### Partial staging

Model interrupted or overlapping staging-image writes (the update was only partially downloaded before the fault):

```yaml
fault_sweep:
  partial_staging:
    enabled: true
```

`partial_staging` always runs with normal image validation behavior. Even if the profile sets `sweep_hash_bypass_symbols`, those bypass patches apply only to faulted runtime sweep points, not to partial-staging checks.

### NVS region

Model a separate config/NVS region that gets corrupted independently of firmware slots:

<!-- docs-test: context=non_overlapping_nvs -->
```yaml
nvs_region:
  address: 0x000F0000
  size: 0x8000
  snapshot: path/to/nvs_snapshot.bin
```

Used with `nvs_corruption` fault sweep config for NVS-specific fault injection modes (bit flip, partial erase, truncation).

The [NVS configuration example](../examples/nvs_config_migration/README.md)
seeds a configuration record, models interrupted updates by truncating it at
two field boundaries, and detects the missing fields with post-boot
`config_checks`.

### Bootloader region

Model the bootloader's own code region for self-update or integrity fault scenarios:

```yaml
bootloader_region:
  base: 0x00000000
  size: 0xC000
```

Enables Tier 0 heuristic classification: writes targeting the bootloader
region are always included in the fault point set regardless of the
heuristic sampling strategy. Note that `bootloader_region_write` is a
classification label, not an injectable fault type -- the actual fault
injection uses `power_loss`, `bit_corruption`, etc. at those write indices.

### Multi-component

Coordinate fault analysis across independently-updatable firmware components (e.g., app MCU + radio coprocessor):

```yaml
multi_component:
  fault_matrix: cross_product
  components:
    - name: app_mcu
      platform: platforms/cortex_m4_flash_fast.repl
      flash_backend: faultFlash
      bootloader: { elf: app_boot.elf, entry: 0x00000000 }
      memory:
        sram: { start: 0x20000000, end: 0x20040000 }
        write_granularity: 4
        page_size: 0x1000
        slots:
          exec: { base: 0x0000C000, size: 0x76000 }
          staging: { base: 0x00082000, size: 0x76000 }
      images:
        exec: app_v1.bin
        staging: app_v2.bin
      success_criteria:
        vtor_in_slot: exec
    - name: radio
      platform: platforms/cortex_m0_nvm.repl
      flash_backend: nvm
      bootloader: { elf: radio_boot.elf, entry: 0x10000000 }
      memory:
        sram: { start: 0x20000000, end: 0x20004000 }
        write_granularity: 8
        page_size: 0x400
        slots:
          exec: { base: 0x10000000, size: 0x40000 }
          staging: { base: 0x10040000, size: 0x40000 }
      images:
        exec: radio_v1.bin
        staging: radio_v2.bin
      success_criteria:
        vtor_in_slot: exec
```

Each component may set its own `flash_backend`; when omitted, a component
inherits the parent profile's top-level `flash_backend`. When components target
different platforms with different peripheral names (such as `faultFlash` on
`cortex_m4_flash_fast.repl` and `nvm` on `cortex_m0_nvm.repl`), set
`flash_backend` on each component so pre-run runtime validation resolves the
right peripheral on each platform.

Each component is swept with the canonical planner and runner.
`fault_matrix: cross_product` currently combines each observed fault result with
independently observed clean controls from the other components. It does not
co-emulate communicating processors; profiles that depend on live inter-component
traffic need a combined Renode platform and should use a normal single-platform
campaign instead.

### Security policy

Model anti-rollback and TOCTOU scenarios:

```yaml
security_policy:
  anti_rollback: true
  minimum_version: 5
  toctou_protection: true
```

The `security_toctou_no_protection.yaml` and
`security_toctou_with_protection.yaml` examples use the committed CRC copy
bootloaders on `cortex_m0_copy_tracked.repl`. The former validates staging
before copying; the latter validates exec after copying and retries a damaged
copy once. The pending flag and expected CRC are seeded before boot. Direct
stores are tracked in four-byte units, and automatic calibration counts the
copy and pending-flag write.

Both profiles require an exec-slot handoff and the staging image's content
hash. Their quick campaigns retain bit corruption and prioritize the vector
words. The unprotected target expects findings. The protected target is a
negative control for one injected corruption and expects none; its retry is
not tested against a second corruption. The explicit emulated stall period
allows handoff settling to complete while classifying a damaged-vector hang
before the run budget expires.

### Update-protocol content and metadata evidence

Runtime fault injection cannot by itself prove that every message path applies
policy to authenticated metadata or that committed bytes are covered by the
accepted authentication result. The optional `update_protocol` block models
that control flow for a bounded static check. This fully synthetic example uses
an optional routing hint, a signed control record, and a generic resource
bundle:

```yaml
update_protocol:
  content:
    control_record: { semantic: signed_control_record }
    resource_bundle: { semantic: resource_bundle }
  destinations:
    quarantine: { role: staging }
    active_store: { role: executable, require_modeled_content: true }
  content_bindings:
    resource_digest:
      authenticated_parent: control_record
      child: resource_bundle
      method: digest
  metadata:
    requested_class:
      source: unsigned_routing_hint
      semantic: deployment_class
      authenticated: false
      available_after: receive_routing_hint
    signed_class:
      source: signed_control_record
      semantic: deployment_class
      authenticated: true
      available_after: authenticate_control_record
  events:
    receive_routing_hint: { kind: message }
    check_requested_class:
      { kind: security_gate, policy: deployment_authorization, metadata: requested_class }
    authenticate_control_record:
      kind: authentication
      covers: [control_record]
    verify_resource_digest:
      kind: content_binding
      content_binding: resource_digest
    write_resource_bundle:
      kind: write
      content: resource_bundle
      destination: active_store
    bind_requested_class:
      { kind: binding, binding: requested_class_matches_signed_record }
    check_signed_class:
      { kind: security_gate, policy: deployment_authorization, metadata: signed_class }
    commit_resource_bundle:
      kind: commit
      destinations: [active_store]
  bindings:
    requested_class_matches_signed_record:
      fields: [requested_class, signed_class]
      before: commit_resource_bundle
      required: true
  required_policies: [deployment_authorization]
  sequences:
    - name: synthetic_deployer
      events:
        - { event: receive_routing_hint, optional_group: routing_hint }
        - { event: check_requested_class, optional_group: routing_hint }
        - authenticate_control_record
        - verify_resource_digest
        - { event: bind_requested_class, optional_group: routing_hint }
        - write_resource_bundle
        - check_signed_class
        - commit_resource_bundle
```

Run the analysis without starting Renode:

```bash
python3 scripts/update_protocol_analyzer.py --profile profiles/my_profile.yaml
```

The analyzer expands explicit sequences plus `optional` events and atomic
`optional_group` entries (up to 256 variants). For every path to a `commit`
event, it checks required policy gates, gate metadata availability, and
expected bindings. Policy names that every commit path must satisfy are listed
in `update_protocol.required_policies`. For compatibility,
`security_policy.anti_rollback: true` also makes the `anti_rollback` gate
mandatory.

A required binding applies when all of its metadata fields are available on a
path. Its `binding` event must occur after those availability events and before
the named commit. This lets an optional routing hint be absent safely, while
requiring it to agree with the signed control record whenever it is present.

Authentication events cover only the content listed in `covers`; authenticating
a control record does not automatically cover a separate resource bundle. A
`content_binding` event propagates coverage from an already covered parent
through a declared digest (or equivalent) relation. Writes to a committed
destination must therefore be covered before the commit. A destination with
`require_modeled_content: true` also requires at least one modeled write.
Staging destinations do not require coverage until content is modeled as a
write into a committed destination. If the model declares any non-staging
destination, every commit path must name its destinations explicitly; an
omitted destination list is a configuration failure because the analyzer cannot
assess what content is committed. Legacy metadata-only protocols without
content/destination declarations retain their existing behavior.

Every write to a non-staging destination must have a later commit that
explicitly names that destination. A path ending after such a write, or writing
again after its last governing commit, reports
`WRITE_WITHOUT_GOVERNING_COMMIT`. Staging-only preparation paths remain
allowed.

For block verification, declare a byte `size` and use half-open ranges such as
`{content: resource_bundle, offset: 0, size: 4096}` in `covers` or `content`.
Overlapping ranges are normalized, and the union must cover every range written
to the committed destination. The analyzer reports
`UNAUTHENTICATED_COMMITTED_CONTENT`,
`CONTENT_AUTHENTICATED_AFTER_COMMIT`, and
`COMMIT_DESTINATION_WITH_UNKNOWN_CONTENT` with the affected sequence, content,
destination, write, commit, and authentication events.

See `profiles/update_protocol_artifact_binding_vulnerable.yaml` and
`profiles/update_protocol_artifact_binding_fixed.yaml` for vendor-neutral
regression models. These encode declared behavior; inspect source or traces to
build an accurate model before treating a clean result as evidence.

### Reviewed versus signed authorization content

Transaction-style authorization flows use the separate
`authorization_review` block. It is intentionally independent of
`update_protocol`: it declares bounded scalar and collection values, review
coverage, and accepted signature/digest coverage. Use `authorization: required`
(or omit the key); boolean authorization values are rejected. Collection item
members declare their own review policy. v1 requires `review: required` for
every authorization-required field and item member. Trusted exemptions are
not available until an enforceable, code-side semantic verifier exists:
`trusted_bindings`, `trusted_binding`, `required_or_trusted`, `hidden`, and
`trusted_validation` declarations are rejected. The declaration digest
excludes trace paths and evidence.
Version 1 supports flat scalar fields and bounded flat collections; structured
scalar layouts are rejected until recursive member evidence is available.
Partial review captures must include exact `reviewed_indices`; parse and signed
captures remain complete.
Declarations alone are inconclusive. Run the dedicated analyzer with one
trace per expanded sequence variant:

```bash
python3 scripts/authorization_review_analyzer.py \
  --profile profiles/my_profile.yaml \
  --trace traces/authorization.normal.json \
  --json
```

Traces must carry the canonical model digest, exact expanded sequence name,
ordered event occurrences, complete type-tagged value evidence, and complete
collection indices. Signed values omitted from required review emit
`SIGNED_FIELD_NOT_REVIEWED`; missing signed coverage, malformed evidence, or
missing traces are never a pass. Audit runs accept repeatable
`--authorization-review-trace` (or
`--trace`) arguments and include this analysis in the JSON and HTML reports.

For a new integration, generate one incomplete observation template per
expanded sequence path:

```bash
python3 scripts/authorization_review_analyzer.py \
  --profile profiles/my_profile.yaml \
  --emit-trace-template-dir traces/authorization
```

The generated JSON keeps the exact model digest, expanded sequence name, event
order, and repeat occurrences while leaving all evidence empty and all
completion/acceptance flags false. The command prints a warning that the files
are incomplete observations, does not analyze them, and never overwrites an
existing output file. Fill the templates with observed evidence before passing
them through `--trace`; unfilled templates produce an `INCONCLUSIVE` result.
Pass one `--trace` argument for each expanded-variant file:

```bash
python3 scripts/authorization_review_analyzer.py \
  --profile profiles/my_profile.yaml \
  --trace traces/authorization/0000-normal-without-0-1.json \
  --trace traces/authorization/0001-normal.json \
  --json
```

`--trace` accepts one path per occurrence; a single `--trace` followed by a
shell glob is not accepted as multiple trace values. Expand the glob yourself
and repeat the option for every path.

## State fuzzer

The `state_fuzzer` block generates random and boundary-value metadata states to stress-test bootloader invariants. Instead of replaying a single known-good metadata configuration, it synthesizes many plausible and deliberately invalid metadata blobs, writes them as `pre_boot_state`, and runs the sweep for each -- catching bootloaders that crash or misbehave on unexpected metadata combinations.

### Configuration

```yaml
state_fuzzer:
  enabled: true
  iterations: 200 # number of random states to generate (default: 100)
  seed: 42 # PRNG seed for reproducibility (default: 0)
  metadata_model: ab_replica # built-in model name, or inline model (see below)
```

`metadata_model` can be either a built-in name (`ab_replica`) or an inline model that describes the metadata region layout:

```yaml
state_fuzzer:
  enabled: true
  iterations: 50
  seed: 0
  metadata_model:
    base_address: 0x00080000
    fill: 0xFF # fill byte for unspecified offsets (default: 0xFF)
    fields:
      - { name: magic, offset: 0, size: 4, valid: [0x4F54414D] }
      - { name: seq, offset: 4, size: 4, type: uint32 }
      - { name: active_slot, offset: 8, size: 4, valid: [0, 1] }
      - { name: state, offset: 16, size: 4, valid_range: [0, 4] }
      - { name: crc, offset: 252, size: 4, type: computed_crc32 }
```

Each field requires `name`, `offset`, and `size`. Optional properties:

- `valid`: list of allowed values (fuzzer picks from these for valid states, generates out-of-range values for invalid states)
- `valid_range`: `[min, max]` inclusive range of allowed values
- `type`: `uint32` (generic integer) or `computed_crc32` (auto-computed CRC-32 over preceding fields; must be the final field; at most one per model)

The fuzzer generates a mix of fully valid states, single-field boundary violations, and random combinations, then checks whether the bootloader handles each gracefully.

## Interpreting results

### Verdicts

Every top-level `verdict` string uses ` — ` (U+2014 em dash flanked by single spaces) between its prefix and reason, and begins with one of four prefixes (`PASS`, `FAIL`, `INCONCLUSIVE`, or `ERROR`). CI must treat only `PASS` as passing. When combining a runtime sweep verdict with auxiliary, preflight, terminal-error, or authorization-review checks, precedence is `FAIL` with findings, then `INCONCLUSIVE`, then `PASS`: an auxiliary or preflight incompleteness downgrades `PASS` (or a zero-finding `FAIL — expected to find issues but found none`) to `INCONCLUSIVE`, whereas an existing `FAIL` that already reports issues keeps `FAIL` and appends the auxiliary incompleteness reason. A `FAIL — expected to find issues but found none` that also carries another failing reason, such as a failed complete state-search policy, is kept as well. Findings from an auxiliary campaign (state fuzzing, fuzz-crash regressions) satisfy only the expectation that issues are found: with `should_find_issues: true` and no sweep issue points they turn that one failure into a `PASS`, while a failed policy, a missing `required_issue_reasons` entry or any other failing source keeps the verdict failing with its reason. Sweep warnings (`(WARNING: ...)`) stay in the verdict whichever source ends up heading it.

| Prefix | Meaning |
| --- | --- |
| `PASS` | Profile expectation held: with `should_find_issues: false`, no non-ignored issue points occurred; with `should_find_issues: true`, expected issues were found (or `allow_control_only_issues: true` matched the expected control outcome with control finding evidence); with `mode: exploratory`, a complete campaign passes whatever it found — read `issue_points` and `bricks` (both are summarized in the verdict line when findings exist). |
| `FAIL` | Unexpected result — issues found when none expected, no issues found when expected, policy gate failed (unclassified findings, complete state-search policy, chain-corpus policy/merge refusal), or incomplete single-profile runtime evidence (`campaign incomplete: ...`, `campaign executed no fault points`, `campaign result coverage is incomplete (stopped_reason=...)`, `control checks failed`). |
| `INCONCLUSIVE` | Auxiliary, merged-shard, or preflight evidence was unavailable or incomplete (for example trigger discovery failed, geometry preflight mismatch, multi-component or state-fuzz/fuzz-crash/authorization-review incompleteness, or a merged state search stopped on a limit: `INCONCLUSIVE — state search stopped on <stopped_reason>`). |
| `ERROR` | Clean control failed before fault dispatch (`ERROR — Clean control failed: ...`), runner failed before the first record (`ERROR — <runner error>`), or a saved report could not be read (`ERROR — failed to read report: ...`). |

Structured status fields derived from `verdict` and campaign summaries:

| Field | Values | Mapping |
| --- | --- | --- |
| `summary.verdict_status` | `pass`, `fail`, `error` | `pass` when the original `verdict` satisfies [the single-line `PASS` rule](report-formats.md#recognizing-a-passing-verdict); `error` when `verdict` begins with `ERROR`, `INCONCLUSIVE`, or `INFRASTRUCTURE`, mentions infrastructure/runner/protocol errors, or the sweep recorded any `infrastructure_error_points` / `runner_error_points` / `protocol_error_points`; `fail` otherwise. (Incomplete runtime campaigns emit a `FAIL — ...` verdict paired with `summary.verdict_status: "error"` when infrastructure errors occurred.) |
| `security_aggregate.status` | `CLEAN`, `FINDINGS`, `INCONCLUSIVE` | `FINDINGS` whenever `issue_points > 0` or `security_bypass_points > 0` (even if auxiliary scope diagnostics exist); otherwise `INCONCLUSIVE` when `inconclusive_reasons` is non-empty (for example unassessed whole-device ownership or incomplete coverage); otherwise `CLEAN`. When `expect.should_find_issues: true` and `expect.allow_control_only_issues: true` produces a `PASS` on a matching control outcome, `security_aggregate` stays consistent with `PASS` instead of reporting missing findings. |

`summary.verdict_causes` lists, for a non-`PASS` verdict, every independent
source that keeps it from passing. It is empty for a `PASS`. Each entry has a
stable `id`, the `reason` text that source contributes, and details where they
apply (`kind`, `campaign`, `stopped_reason`, `count`, `component`). A source is
listed even when the text of another source heads the verdict, so the list,
not the verdict wording, is what a script should read. Single-component and
multi-component audit reports, the geometry preflight failure report and
`tardigrade report --rejudge` output carry the list; a report written because
trigger discovery or the runner failed before the sweep, a merged state-search
report and an initial-state wrapper report do not. An identifier never
covers both a finding and an incomplete or failed check. The sweep,
multi-fault and partial-staging campaigns contribute the one cause that decided
their verdict. The exception is a state search that stopped at its configured
`max_new_states` bound: only exploration was cut short, so the cause the
gathered evidence raises on its own (for example `sweep_findings`,
`control_checks` or `expected_findings_missing`) is listed after the
`coverage_incomplete` entry, while the verdict text still names the bound. The
identifiers are:

| `id` | Source |
| --- | --- |
| `sweep_findings` | Issue points in the sweep, multi-fault or partial-staging campaigns when none were expected (`issue_points`, non-ignored) |
| `expected_findings_missing` | `should_find_issues: true` and no finding in the sweep or an auxiliary campaign |
| `required_issue_reason_missing` | An `expect.required_issue_reasons` entry absent from the non-ignored issue points (`reasons`) |
| `expected_points_mismatch` | An `expect.points` assertion did not hold |
| `per_mode_expectations` | `expect.findings_per_mode` was not met |
| `control_checks` | The clean control (or a partial-staging complete-image control) failed its checks |
| `clean_control` | The clean control failed before fault dispatch (`ERROR` verdict) |
| `infrastructure` | Timeouts, infrastructure or protocol errors, malformed or missing results, worker OOM kills, an unusable control run (`kind`) |
| `coverage_incomplete` | The campaign did not evaluate what it planned: skipped or unfired points, or a state search that stopped early (`stopped_reason`) |
| `no_points_executed` | The campaign requested or injected no fault points |
| `fault_kind_coverage` | A requested fault kind or torn-word mode has no planned or judged points |
| `calibration_coverage` | Calibration never exercised the declared slots |
| `trace_replay_cross_check` | A trace-replay cross-check failed |
| `snapshot_verification` | A sampled `snapshot_start` verification disagreed |
| `unclassified_findings` | `--fail-on-unclassified-findings` with unclassified finding states (`count`) |
| `complete_search_unclassified_findings` | `--require-complete-state-search` on a search that met every other requirement and has unclassified finding states; `reason` is the policy's own reason |
| `complete_state_search_policy` | `--require-complete-state-search` failed on any other requirement; `reason` is the policy's own reason |
| `geometry_preflight` | The compiled flash map disagrees with the profile |
| `auxiliary_findings` | State-fuzz or fuzz-crash findings when none were expected (`count`, `campaigns`) |
| `auxiliary_infrastructure` | A state-fuzz or fuzz-crash campaign was incomplete or inconsistent (`campaign`; `kind` is `infrastructure_errors` or `timeouts` when state-fuzz scenarios ran without a result) |
| `fuzz_crash_regression` | A fuzz-crash regression audit did not pass |
| `terminal_error` | A terminal-error path escaped |
| `terminal_error_infrastructure` | The terminal-error campaign had infrastructure errors or unresolved candidates |
| `authorization_review` | The authorization review analysis found a mismatch |
| `authorization_review_incomplete` | The authorization review evidence was incomplete |
| `chain_corpus_refusal` | The chain corpus update was refused (`rules`) |
| `chain_corpus_policy` | A chain corpus replay policy gate failed |
| `component_results` | Multi-component results were missing or malformed |
| `verdict_input_missing` | `tardigrade report --rejudge` could not re-evaluate an input the saved report does not record (`inputs`) |

An unavailable calibration trace or `swap_progress` inference is reported as a
coverage diagnostic. It makes `security_aggregate.status` `INCONCLUSIVE` only
when the profile actually enables the corresponding trace-dependent selector;
optional coverage that was not configured does not turn an otherwise complete
security result inconclusive. Missing coverage for an enabled selector, and
all runtime or infrastructure failures, remain fail-closed.

For write/erase-style campaigns, a clean `PASS` also requires calibration coverage. Trailer classification uses the erase sector containing each slot’s last byte, clipped to the slot, with declared regions ahead of modeled regions and the run page as fallback. If a slot has no area before that sector, operations in it count as slot data for the coverage summary; that summary cannot distinguish trailer-only activity in such a slot. Fault-point selection retains its trailer treatment for the whole slot. If calibration shows undeclared trailer-only writes (`metadata_only`), traffic outside declared slots (`outside_slots_only`), or no NVM activity (`no_nvm_activity`), tardigrade treats the run as a failed setup rather than evidence that the bootloader is clean; explicitly declared `metadata_fault_regions` (`named_metadata_only`, used by partition-selection bootloaders such as ESP-IDF `otadata`) count as valid coverage for trace-coverage fault types. The report records the authoritative coverage representation in `calibration.coverage.write_trace_source`; exact-only MRAM calibration reports `exact_mram_program_trace` instead of declaring coverage unavailable.

### Known finding classes

Profiles can classify distinct persistent failure states, including classes
that fail the same checks:

```yaml
known_findings:
  first_record_lost:
    exactly_finding_codes: [RECORD_LOSS]
    none_finding_codes: [HEADER_LOSS]
    fault_class: unrecoverable
    exactly_failed_checks: [records_survive]
    none_failed_checks: [header_survives]
    cut_chain:
      # A class can accept one or two cuts. Only listed positions are tested.
      length: [1, 2]
      positions:
        0:
          # A one-cut ID survives ordinal movement. `keys` is an alias.
          cut_ids: [chain-61a93b79928c08c914725f77]
          operation_kind: program
          function: flash_write
          call_chain: [fcb_append, boot_go]
          target: {range: primary, offset: 256}
        1:
          operation_kind: program
          function: flash_write
          any_of:
            - ranges: [[0, 9]]
              call_chains:
                - [write_page, delete_entry]
                - [write_page, delete_index]
              target_range: {range: primary, min_offset: 512, max_offset: 1024}
            - ranges: [[11, 25]]
              call_chains: [[write_page, rebuild_store]]
              target_range: {range: primary, min_offset: 0, max_offset: 512}
              occurrence: 1
            - ranges: [[41, 80]]
              call_chains: [[write_page, rebuild_store]]
              target_range: {range: primary, min_offset: 0, max_offset: 256}
              occurrence_range: {min: 4}
      # Optional exact-replay identity; entry IDs do not depend on ordinals.
      stable_chain_ids: [chain-9e4310]
      # Optional replay fallback against the corpus entry's original keys.
      replay_positions: recorded
    paths_after_cut:
      unchanged: {head: 4}
      lost: {"record[0]": null}
    paths_after_repeat:
      unchanged: {head: 4}
      changed: {"record[0]": 0}
    written_path_values:
      after_cut: {"record[0]": 17}
      after_repeat: {"record[0]": 0}
    boot_outcomes: [hard_fault, success]
```

The three legacy lists (`finding_codes`, `failed_checks`, and
`failed_memory_checks`) form one any-overlap test: a row matches when it shares
a value with any of the three lists. Use the `exactly_*` and `none_*` forms
(`exactly_finding_codes`, `none_finding_codes`, `exactly_failed_checks`,
`none_failed_checks`, `exactly_failed_memory_checks`,
`none_failed_memory_checks`) to require each dimension independently.
`fault_class` accepts one value or a list of accepted values. The corresponding
failed-check matchers are `exactly_failed_checks` and `none_failed_checks`,
which compare only invariant, semantic assertion, semantic observation, and
metadata delta failures (`kind` in `invariant`, `semantic_assertion`,
`semantic_observation`, `metadata_delta`). Unmet `success_criteria.memory_checks`
are intentionally excluded from `exactly_failed_checks` and `none_failed_checks`
so fault-crash classes with `exactly_failed_checks: []` do not stop matching
when a faulted boot exits before liveness variables are written; use
`exactly_failed_memory_checks`, `none_failed_memory_checks`, or
`failed_memory_checks` to match unmet effective-boot memory checks by check
`name` (or `symbol`, or `summary` / `memory_check[i] @ addr`).
Finding codes in `invariant_violations[*].details.finding_code` participate
automatically. `finding_class` remains available only to the legacy loose
`finding_codes` matcher; it is not an observed finding code for an exact-code
matcher.

Every class needs at least one matcher that selects states. The loader refuses
an empty `fault_class`, `boot_outcomes` or `cut_index_ranges` (an empty list,
an empty mapping or `null`) and names the class and the key, because an empty
matcher would otherwise accept every failing state. An empty `none_*` list
excludes nothing and does not count as a matcher, so a class with nothing else
is refused. An `exactly_*: []` list is a matcher: it requires that dimension to
be empty.

The legacy `cut_index_ranges` matcher tests the first cut, with inclusive
`program` or `erase` ranges. `cut_chain` is the positional form for recovery
searches. Its `length` is one positive integer or a list of accepted lengths.
When a shorter accepted length has no listed position, that position is not
tested; one class can cover a one-cut state while constraining the second cut
of its two-cut states.
Each `positions` entry can specify an operation kind and one or more inclusive,
possibly disjoint ranges. A position can use the compact
`program: [[2, 8], [12, 14]]` form shown above or the explicit
`operation_kind` plus `ranges` form. A position list is also accepted, where
the list index is the cut position. A position can instead, or additionally,
identify the interrupted site from its observed corpus key:

- `cut_ids` (alias `keys`) accepts canonical IDs computed for that position's
  single observed key. It does not fall back to an ordinal when the cut is
  unkeyed or has a different key.
- `function` requires an exact observed function. `call_chain` requires the
  exact ordered caller list; `call_chain_contains` requires each listed caller
  and permits additional frames. `call_chains` accepts a non-empty list of
  exact ordered caller lists. Use either `call_chain` or `call_chains` on one
  matcher.
- `target` accepts either `{address: ...}` or `{range: ..., offset: ...}`.
  `address` is shorthand for the absolute-address form. Named targets are
  resolved from profile metadata regions and slots, so an absolute and named
  target can identify the same site. Integer addresses can also use base-0
  strings such as `"0x20001000"`.
- `target_range` accepts one inclusive interval, while `target_ranges` accepts
  a non-empty list. A named interval uses `range` with
  `start_offset`/`end_offset` or `min_offset`/`max_offset`; an absolute interval
  uses `start`/`end`. Named and absolute forms are resolved to addresses before
  comparison, so either form can match an observed target in the other form.
  Use only one of `target`, `address`, `target_range`, or `target_ranges` on a
  matcher.
- `occurrence` requires one positive observed-key occurrence.
  `occurrence_range` uses a positive inclusive `min` and an optional `max`;
  an omitted or null `max` has no upper bound.

`any_of` accepts a non-empty list of position matchers and succeeds when one
whole branch matches. Constraints outside `any_of` apply to every branch, and
branches can contain the same fields (including another `any_of`). A range-only
branch inherits the surrounding `operation_kind`. The matcher never combines
the ordinal range from one branch with the call chain, target, or occurrence
from another branch.

These constraints are conjunctive, and site-only positions do not need an
ordinal range or operation kind. If a position or any of its alternatives has
a site constraint, it requires complete canonical corpus keys for every cut in
the chain; an ordinal-only alternative does not permit an unkeyed or malformed
cut to bypass that requirement. Each observed key must contain the complete
key fields, and its operation kind, ordinal hint, and target address must agree
with the recorded cut. `stable_chain_ids` matches
the canonical ID derived from the ordered observed corpus keys, not the
requested replay ID. Every replay resolution must be exact, the observed key
kind and target address must agree with its cut and the row's final fault
address, and any declared keyed ID must agree with the derived ID. Named-range
targets are resolved from profile metadata regions and slots before address
comparison. A replay row must carry the complete `resolutions` list; cut keys
alone cannot substitute for it. The key identity excludes the ordinal hint, so
an exact replay keeps matching when operation indices move. Approximate,
incomplete, or contradictory replay evidence is rejected. An explored row can
carry newly observed keys whose ID is not yet listed by the class and still use
the positional constraints as its fallback. By default, replay rows remain bound to exact accepted IDs. Set
`replay_positions` on a `cut_chain` that declares `positions` to:

- `recorded` — test `positions` against the corpus entry's original keys and
  ordinal hints when an exact replay's ID is not listed;
- `observed` — test `positions` against the current run's verified
  `observed_key` evidence (allowing declarative positional rules to match exact
  corpus replays without maintaining external `stable_chain_ids` lists); or
- `observed_or_recorded` — match when either the verified observed keys or the
  original recorded keys satisfy `positions`.

Intermediate rows use the original or observed key prefix. The row must still prove its
current replay with complete exact resolutions, and its recorded keys must
agree with both the current key identities and its entry or prefix ID.
Approximate, incomplete, or contradictory replay evidence never falls back to
recorded positions. A listed stable ID remains authoritative.

`corpus_replay` itself is validated before a known class can match. It must be
a mapping with an `entry_id` string whose non-empty value begins with `chain-`
or `seed-`; `final`, when present, must be boolean. A final row (including a
legacy row with no `final`) requires any `chain-*` source ID and any supplied
`prefix_entry_id` to equal the canonical observed chain ID. A `seed-*` source
ID is provenance rather than a keyed chain ID and may remain on a final row.
An intermediate row uses `final: false`, must be marked as a replay step, and
must supply the canonical prefix ID; its full entry ID cannot masquerade as
that prefix. Missing, empty, non-string, or differently prefixed source IDs
fail closed.

When a class requires `uncorrectable_read_of_cut_word`, classification also
validates the evidence that produced the code. The top-level finding and every
executed boot cycle must identify the cut word, every executed cycle must be a
hard fault carrying that finding class and address, and
`uncorrectable_cut_word_cycles` must cover those cycles exactly. The row's
fault address and final cut address fields must agree when recovery-state
search metadata is present. An ordinary single-cut sweep has no recovery-state
chain and is validated from its top-level and per-cycle evidence instead.
Conflicting, missing, malformed, or duplicate evidence leaves the state
unclassified.

Path matchers are exact per disposition. A list such as
`lost: ["record[0]"]` matches path names only. A mapping such as
`lost: {"record[0]": null}` also requires the exact observed values. The
supported dispositions are `unchanged`, `lost`, and `changed`.
`written_path_values` is an exact stage-and-path-qualified mapping and never
uses raw `write_log` values. The older list-valued `written_values` matcher is
retained for profiles that intentionally aggregate unqualified values from
semantic evidence and the raw write log. `boot_outcomes` is the ordered outcome
for every cycle, or it can map zero-based cycle indices to required outcomes.
Duplicate observations of one stage and path must agree and must not assign the
same path to different dispositions. Missing `actual` is different from an
explicit `actual: null`, and neither is treated as an absent path; conflicting
or value-less evidence cannot satisfy an exact value map.

For invariant-driven classification, put structured evidence in
`invariant_violations[*].details` using this convention:

<!-- docs-test: skip=true reason="invariant_violations report details excerpt, not a profile" -->
```yaml
details:
  finding_code: RECORD_LOSS
  path_diffs:
    after_cut:
      - {path: head, actual: 4, expected: 4}
      - {path: "record[0]", actual: null, expected: 17}
    after_repeat:
      - {path: "record[0]", actual: 0, expected: 17}
  written_path_values:
    after_cut: {"record[0]": 17}
    after_repeat: {"record[0]": 0}
```

A diff can set `disposition` explicitly to `unchanged`, `lost`, or `changed`.
Without it, equal actual and expected values are unchanged, a null actual with
a non-null expected value is lost, and every other difference is changed.
`actual_value`/`expected_value` are accepted aliases. The same disposition
groups can instead be placed directly under `details.after_cut` and
`details.after_repeat`.

`reference_state_atomicity` evidence is supported directly as well. Only its
violating cut and repeat paths supply matcher evidence; passing observations
are intentionally omitted. Violating rewritten paths also supply
`written_path_values`. Custom invariants continue to use the convention above.

Counts are by `state_identity`, so multiple cut points that reach the same
persistent bytes count once (including `unclassified_findings` when no
`known_findings` classes are configured). Every result row assigned to that
identity must independently satisfy the class, including its cut chain and
cycle outcomes; conflicting rows make the state unclassified. A state must
match exactly one class. Each entry in `known_findings.unclassified_states`
records one of five `reason` values:

- `no_matching_class`: no configured class matched the state's rows.
- `multiple_matching_classes`: more than one configured class matched the state.
- `ambiguous_point_state`: a single `point_id` mapped to more than one `state_identity`.
- `finding_without_failure`: a non-dismissed, non-timed-out row carried finding evidence without being classified as an issue point.
- `finding_without_result_row`: a failure state had no backing result row in the report.

With `--fail-on-unclassified-findings`, an otherwise passing campaign fails if any
state does not; the option never changes an existing `FAIL` or `INCONCLUSIVE`
verdict into a pass.

### Finding validation stages

After a sweep, the finding validator (`scripts/finding_validator.py`) reviews
each injected point that is an issue point, plus every instruction-skip point
that ended in a denial of service. It assigns each reviewed record exactly one
stage. `summary.runtime_sweep.finding_stages` holds the three counts,
`finding_stages_total` is their sum, and `finding_stages_summary` states the
same numbers in one sentence. `validated_findings`, `candidate_findings` and
`dismissed_findings` repeat the three counts under their older names; they are
the same records, not additional findings.

The stage counts and the verdict's issue-point count measure different things.
The verdict counts reportable issue points. The staged total can be larger,
because a dismissed record (for example an instruction-skip denial of service
under the `security` severity model) is staged without being an issue point.

- **Validated**: the validator found no reason to discount the observation
  under the declared fault model. What that involves depends on the fault type:
  - Power-loss cuts (interrupted writes and erases) get no additional run.
    Every such issue point is staged `validated` from its original
    observation.
  - Bit-corruption and other continue-after-fault write faults are validated
    unless one of the dismissal conditions below applies.
  - Instruction skips are validated when a replay with the primary NOP skip
    model reproduces the failure, when a replay fails in infrastructure or
    times out before any model confirms `bypass` (disposition
    `replay_infrastructure_error`: kept reportable in `issue_points` so
    infrastructure errors never silently dismiss a finding), or, under the
    `availability` severity model, when the skip caused a denial of service.
- **Candidate**: excluded from reportable `issue_points`, `bricks`, and
  `security_bypass_points` (counted in `candidate_findings`), and marks
  `security_aggregate.status` as `INCONCLUSIVE` when no validated findings
  exist. Used for an instruction-skip observation that the primary NOP replay
  did not reproduce but a branch-inversion replay did, or whose skip address
  the validator was unable to resolve for replay.
- **Dismissed**: excluded from reportable findings. The conditions are: a
  later verification layer rejected the faulted path; the skip never produced
  a successful return from the targeted verification layer; the result was a
  denial of service under the `security` severity model; every attempted replay
  model completed without reproducing it (`no_bypass`); a non-power write fault
  halted the first phase (a harness artifact); or a later write replaced the
  faulted word.

"Validated" establishes that the emulated run produced the recorded outcome
under the profile's fault model and success criteria. It does not establish a
firmware defect, and it does not judge whether the profile's expectation is
the right one. A cut that leaves the previous image installed and booting is
staged `validated` when the profile expects only the new image: the
observation is real, and whether it is a defect depends on whether the product
accepts staying on the previous image (see `previous_image` below). It also
says nothing about boots that were not observed or about physical hardware.

### Boot outcomes

Each finalized result row sets `boot_outcome` to one of the canonical values in `scripts/report_enums.py` (`BOOT_OUTCOMES`):

| Outcome               | Meaning                                                                             |
| --------------------- | ----------------------------------------------------------------------------------- |
| `success`             | Device booted to the correct slot and satisfied all configured boot criteria        |
| `previous_image`      | The CPU ran inside the intact pre-update image excluded by the image expectation    |
| `wrong_image`         | Device booted to the wrong slot or with mismatched image/content criteria           |
| `memory_checks_unmet` | Device booted valid image content, but one or more `memory_checks` never all held before the budget ended |
| `criteria_unmet`      | Rejudged report only: a re-evaluated `success_criteria` check (`marker_value`, `vtor_in_slot`, `pc_in_slot`) failed against recorded signals |
| `no_boot`             | Device did not reach any valid vector table                                         |
| `wrong_pc`            | PC ended up outside all known slots                                                 |
| `hard_fault`          | Recovery fault evidence or an invalid reset vector was observed                     |
| `bus_fault`           | Recovery triggered a BusFault exception                                             |
| `misaligned_vtor`     | VTOR pointed to an unaligned vector table address                                   |
| `timeout`             | An emulation, instruction, or wall-clock limit expired; evidence is incomplete      |
| `infra_error`         | Runner, emulator, or protocol failure prevented a valid observation                 |
| `skipped`             | Point was intentionally skipped without injecting a fault                           |

`effective_outcome` (`EFFECTIVE_OUTCOMES` in `scripts/report_enums.py`) starts from the effective boot outcome (`initial_boot_outcome`, or a promoted final-cycle outcome on multi-boot rows), returns `checks_failed` when that boot outcome is `success` and invariant, semantic, metadata-delta, or effective-boot memory checks fail, and otherwise returns the effective boot outcome (or `unknown` / `inconclusive` if absent).

`previous_image` requires a matching digest from the booted slot and a PC
inside the verified image extent. The digest normally comes from `images.exec`.
With `image_hash: true`, set `success_criteria.previous_image` to a different
declared image name if the previous image starts in another slot. For example,
a revert profile can set `previous_image: staging` when `exec` starts with a
trial image. This reference affects reporting only.

`previous_image` remains an issue point when the profile excludes that image.
Use `success_criteria.allowed_images` in place of `expected_image` to accept
both images. Other configured success checks still apply. An explicit
anti-rollback or approved-image rejection keeps `wrong_image`. Mixed image
content also keeps `wrong_image`. `signals.previous_image_evidence` is
`unavailable` when the runtime lacks a trustworthy comparison, such as when a
profile uses only a version marker. A comparison records `matched` or `different`.

In `summary.runtime_sweep`, `failure_outcomes` and `failure_classes` count
`previous_image` under its own key, and `issue_breakdown` gains a
`previous_image` key when such points exist. `issue_breakdown.boot_mismatch`
keeps counting every other boot mismatch, including `wrong_image`. The verdict
line follows the same split, for example `found 766 issue points (512 boot
mismatches, 254 previous_image, 0 semantic, 0 invariant)`, followed by a note
that names `success_criteria.allowed_images`.

Execution failure has precedence over content identity. An observed recovery
HardFault, active fault handler, invalid reset vector, or terminal liveness
stall is reported as `hard_fault` or `no_boot`; an accompanying digest mismatch
is retained in `signals.content_mismatch` and `signals.supporting_outcomes`
instead of replacing the crash with `wrong_image`. Exhausting an emulation,
instruction, or wall-clock limit remains an incomplete observation (`timeout`)
even if image bytes differ — except when a reset-gated run completes its
emulation or instruction budget with valid post-reset content and unmet
`memory_checks`, which reports `memory_checks_unmet` and names the failing
checks in `signals.unmet_memory_checks`, `signals.failed_memory_checks`, and
`signals.failure_reason` (a wall-clock timeout still remains `timeout`).
Captured execution is progress evidence, not terminal `no_boot` or
successful-boot evidence.

For single-cut injected MRAM programs and interrupted erases, the backend
contract is fail-closed. The per-point record includes `mram_fault_evidence`
with `contract_version` (`1`), `exact` (`true` when every required field is
consistent), `operation_kind` (`"program"` or `"erase"`), the selected and
backend write/erase indices (`selected_write_index` / `backend_write_index` or
`selected_erase_index` / `backend_erase_index`), absolute address
(`program_address` / `erase_address`), `offset`, exact unit size
(`program_width` / `erase_size`), intended/pre/post byte strings
(`intended_bytes`, `pre_program_bytes` / `pre_erase_bytes`,
`post_fault_bytes` / `post_erase_bytes`), uncorrectable marks
(`word_marked_uncorrectable`, `uncorrectable_word_address`, and on erase rows
`uncorrectable_words`), operation trace length up to and including the cut
(`write_trace_count` or `erase_trace_count`), and when available `fault_pc` and
`fault_call_context`. By default, live and trace-replay rows emit the same
evidence keys; when `TARDIGRADE_EMBED_EVIDENCE_WRITE_TRACE=1` is set,
`write_trace` is embedded on both live and trace-replay program rows while
`erase_trace` is embedded on live erase rows only (trace-replay erase rows
report `erase_trace_count` without `erase_trace`).
`summary.runtime_sweep.failures[].mram_fault_evidence` mirrors the trace count
as `write_trace_events` or `erase_trace_events`. Recovery state-search
(`fault_type: "rs"`) and explicit multi-cut (`fault_type: "p2:..."` / `pc:...`)
rows record per-cut locations in `recovery_state_search.chain.cuts[]` /
`phase2_fault` and their post-cut image comparison in `fault_snapshot` rather
than single-cut `mram_fault_evidence` or `fault_snapshot_file`.
`fault_snapshot` describes the immediate post-fault persistent-memory image
with its SHA-256, closest declared image, differing-byte count, and compact
differing ranges. For single-cut rows where a raw snapshot is captured,
`fault_snapshot_file` points into the kept `audit_runs/` directory when
`--keep-run-artifacts` is passed, or to a copied file in
`<report>.snapshots/` beside the finished JSON report otherwise, so every
`fault_snapshot_file` in a finished report exists on disk. Missing or
contradictory address/width data is an infrastructure error and cannot
contribute valid campaign evidence.

### Failure classes and row status fields

`fault_class` (`FAULT_CLASSES` in `scripts/report_enums.py`) classifies the **boot-level outcome** (and host-side disposition/security-policy categories). Because it describes the boot outcome rather than post-boot semantic/invariant checks, a boot that reaches `boot_outcome: success` and then fails a profile check keeps `fault_class: recoverable` while `effective_outcome` is `checks_failed` and `failure_category` is `invariant_violation`.

| Class | Meaning |
| --- | --- |
| `recoverable` | Boot reached the expected image/slot (`boot_outcome: success`; check `effective_outcome` for post-boot check failures) |
| `previous_image` | Booted the intact previous image outside `success_criteria.allowed_images` |
| `resilient_rollback` | Fault-injected multi-boot point that booted `success` initially and settled on `previous_image` with a verified previous-image digest (`previous_image_evidence: matched`), no anti-rollback rejection, and the previous image allowed by profile policy (`wrong_image` never counts as a resilient rollback) |
| `wrong_image` | Booted with wrong slot/image or content mismatch |
| `silent_corruption` | `wrong_image` boot whose `image_hash_match` is `"unknown"` at the expected slot |
| `memory_checks_unmet` | Booted valid firmware content, but required runtime `memory_checks` never held |
| `unrecoverable` | Device did not boot (`no_boot`, `hard_fault`, `wrong_pc`, `misaligned_vtor`, `criteria_unmet`) — brick |
| `safe_dos` | Benign denial-of-service / BusFault / instruction-skip crash under the security severity model |
| `incomplete` | Emulation or wall-clock timeout (`boot_outcome: timeout`) |
| `infrastructure_error` | Runner, emulator, or protocol failure (`boot_outcome: infra_error`) |
| `skipped` | Point was skipped without fault injection |
| `writeback_buffer_loss` | Writeback cache loss classification |
| `config_lost`, `config_crash` | NVS/configuration loss or crash |
| `rollback_accepted`, `toctou_corruption` | Security-policy anti-rollback or TOCTOU violation |
| `boot_count_exhausted`, `boot_count_suppressed`, `rollback_floor_decreased`, `metadata_delta_violation` | Metadata-delta policy violation |
| `candidate`, `harness_artifact`, `self_healed`, `defense_in_depth`, `low_confidence` | Finding-validator disposition/stage classes |

Per-row status and classification fields (`scripts/report_enums.py`):

- `status` (`ROW_STATUSES`): `cut_and_judged` (fault injected and evaluated), `not_cut` (control or unfired fault), `infrastructure_failure` (runner/emulator error or unresolved timeout), `skipped` (intentionally skipped).
- `failure_category` (`FAILURE_CATEGORIES`, omitted on passing/skipped rows): `fault_finding`, `invariant_violation` (for `effective_outcome: checks_failed`), `infra_error`, `initial_timeout`, `followup_timeout`, `recovery_skipped`, `recovery_skipped_point_budget`.
- `operation_kind` (`OPERATION_KINDS`): `program`, `erase`, `control` (for clean controls), or `other` (for non-write/erase fault types such as `rs`, timed resets, or instruction skips).
- `error_kind` (`ROW_ERROR_KINDS`, present on `infrastructure_failure` rows): specific failure code such as `runner_error`, `timeout`, `wall_timeout`, `followup_timeout`, `point_budget_timeout`, `sweep_deadline_exceeded`, `protocol_error`, `worker_oom_kill`, `invariant_evaluation_error`, etc.

### Report JSON structure

See the generated [Report and Corpus Field Reference](report-fields.md) (built from `schemas/audit-report.schema.json`, `schemas/corpus-summary.schema.json`, and `schemas/corpus.schema.json`) for the complete field-by-field contract, `report_schema_version` vs profile `schema_version`, stability commitments (`stable` vs `diagnostic`), and enum sets.

```
summary.runtime_sweep.point_counts
  .kinds.<kind>.requested               -- points selected or dynamically computed
  .kinds.<kind>.run                     -- requests that returned a result record
  .kinds.<kind>.evaluated               -- completed observations usable as evidence
  .kinds.<kind>.skipped                 -- selected or computed but intentionally not evaluated
  .kinds.<kind>.skip_reasons            -- skipped count grouped by reason
  .kinds.<kind>.infrastructure_error    -- returned with infrastructure failure
  .kinds.<kind>.timeout                 -- returned with a point-level timeout
  .kinds.<kind>.reused                  -- state-search states reused without another boot
  .kinds.<kind>.missing                 -- requested with neither a result, recorded skip, nor reuse
  .kinds.<kind>.issues                  -- issue points with this kind's denominator
  .trace_replay_cross_checks.run        -- sampled live comparisons performed
  .trace_replay_cross_checks.passed     -- sampled comparisons that matched
  .trace_replay_cross_checks.failed     -- sampled comparisons that failed as infrastructure errors
  .calibration.program                  -- calibrated writes and their direct/represented coverage
  .calibration.erase                    -- calibrated erases and their direct/represented coverage
summary.runtime_sweep.control           -- control-boot summary (mirrors effective_failed_checks and failed_checks_detail when control checks fail; omits both when control passes)
summary.runtime_sweep.timing            -- per-phase timing breakdown
summary.runtime_sweep.recovery_coverage -- aggregated recovery code coverage report (also mirrored at top-level recovery_coverage)
recovery_coverage                       -- top-level recovery code coverage summary, per-function/per-line attribution, and uncovered basic blocks
runtime_sweep_results[]                 -- per-point detail
  .fault_at                             -- which write or erase was faulted
  .fault_type                           -- wire code ("w", "e", "b", "rs", "p2:...", "control", etc.)
  .operation_kind                       -- "program", "erase", "control", or "other"
  .point_id                             -- point label used by reports: "clean control", "w[0]", "e[0]", "power_loss[0] → power_loss[1]", or "power_loss[6] → power_loss[2] (state <sha256>, generation 2)"
  .status                               -- "cut_and_judged", "not_cut", "infrastructure_failure", or "skipped"
  .failure_category                     -- (omitted on passing/skipped rows) "fault_finding", "invariant_violation", "infra_error", "initial_timeout", "followup_timeout", "recovery_skipped", or "recovery_skipped_point_budget"
  .error_kind                           -- (infrastructure_failure rows) machine-readable error code (e.g. "runner_error", "sweep_deadline_exceeded", "timeout", "worker_oom_kill")
  .boot_outcome                         -- canonical boot outcome (see Boot outcomes table)
  .effective_outcome                    -- (string, always present on finalized rows) final per-row verdict outcome; "checks_failed" when the effective boot outcome (the final boot on promoted multi-boot rows, or cycle 0 otherwise) is "success" and checks for that boot/row fail, otherwise the effective boot outcome
  .effective_failed_checks              -- (list[{kind: string, name: string}], present when effective checks fail) failed invariant, semantic assertion, semantic observation, metadata delta, or effective-boot memory checks; omitted when all effective checks pass
  .failed_checks_detail                 -- (list[{check: string, finding_code: string | null, kind: string, cycle?: int}], present when checks fail) deduplicated per-check failure records pairing check names with finding codes (or null); multi-boot rows tag memory check failures with their integer cycle index (retaining earlier cycles such as cycle 0 after a follow-up recovery); omitted when all checks pass
  .closest_declared_image               -- (string, present when snapshot image comparison ran) declared image name closest to the fault snapshot, copied from fault_snapshot.closest_declared_image.name or signals.fault_snapshot_closest_image
  .differing_bytes                      -- (integer, present when snapshot byte-difference count was recorded) byte count differing from closest_declared_image, copied from fault_snapshot.closest_declared_image.differing_bytes or signals.fault_snapshot_differing_bytes
  .fault_class                          -- recoverable/previous_image/wrong_image/unrecoverable
  .signals                              -- raw harness signals (VTOR, markers, etc.)
  .recovery_coverage                    -- (when recovery_coverage is enabled) per-boot executed probe PCs and recording overhead
  .mram_fault_evidence                  -- (single-cut MRAM rows) contract_version, exact, exact program/erase bytes, address, offset, width/size, uncorrectable marks (uncorrectable_word_address; plus uncorrectable_words on erase rows), cut-prefix write_trace_count/erase_trace_count (with TARDIGRADE_EMBED_EVIDENCE_WRITE_TRACE=1, write_trace on live/replay program rows and erase_trace on live erase rows), optional fault_pc/fault_call_context
  .fault_snapshot                       -- immediate digest, closest image, byte ranges
  .fault_snapshot_file                  -- (single-cut MRAM rows) path to raw immediate persistent-memory snapshot (in audit_runs/ with --keep-run-artifacts, or materialized in <report>.snapshots/ otherwise)
  .postmortem_partition_dump            -- (no_boot only) bounded slot sector runs, header/trailer data and partition evidence
  .resume_trace                         -- (no_boot only) resumed NVM operations, totals, stop/timing and final boot state
    .nvm_operations                     -- ordered writes/erases, capped at 1024 operations by default
    .operation_count, .op_trace_truncated -- retained operation count and whether the cap was reached
    .total_writes, .total_erases         -- observed resumed storage totals
    .fault_at, .fault_type               -- cut being resumed
    .stop_reason, .elapsed_s, .emulated_s, .iters -- resumed boot stop and timing
    .final_pc, .final_vtor, .boot_outcome, .boot_slot -- final resumed boot state
    .enabled, .reason                   -- availability; reason when disabled
```

For each slot, `postmortem_partition_dump.slots.<slot>.sector_summary`
reports exact sector totals: `count`, `all_erased_count` and
`non_erased_count`. A sector is erased when every byte matches the owning
memory's erase value. The dump states the selected storage's byte value once
in `postmortem_partition_dump.erase_fill`. For a combined storage backend,
`erase_fill_regions` lists any internal-flash override with its `base`, `size`
and `erase_fill`; addresses outside those regions use the default value.
Beside each erase value, `erase_fill_source` identifies `model`, `profile`,
or `backend_default`. The running model's `EraseFill` takes precedence,
followed by the declared `memory.erase_fill`, then the backend default.
Image digest padding does not select the evidence's erase value.

Header, vector, trailer and partition evidence report `all_erased` and
`non_erased_count`. Counts and SHA-256 digests cover every readable byte.
`raw_base64` stores the first 4096 bytes at most, with `raw_base64_bytes`
and `raw_base64_truncated` describing its extent. A window that fits this
limit has no byte preview. For a larger window, `non_erased_runs` samples
not-erased bytes beyond the raw prefix as `{offset, hex}` runs; offsets are
relative to the window. The sample retains at most 512 bytes across at most
32 runs. `non_erased_runs_truncated` is true when any not-erased byte beyond
the prefix is omitted. An erased gap separates runs and carries no byte
payload. The count includes sampled and omitted bytes.

Trailer status evidence reports `status_non_erased_count`. Its bytes are
in the trailer's raw prefix or run sample, including status bytes beyond
4096 in a larger trailer window. The run sample can omit status bytes;
its truncation flag makes that limit explicit. The trailer's
`copy_done_state` and `image_ok_state` follow MCUboot's single-byte flag
rules: the device erase value means `unset`, byte `0x01` means `set`, and
another value means `bad`. The raw flag words remain in `copy_done` and
`image_ok`; padding bytes do not determine flag state. These decoded fields
describe the diagnostic trailer layout with flag positions 32 and 24 bytes
before the slot end.

Streamed partition evidence stores a raw prefix and a suffix in `tail_hex`,
with the suffix's `tail_offset`, `tail_address`, `tail_size`, `tail_source`
and `tail_provenance`. The default suffix limit is 512 bytes. Suffix bytes
already in the prefix are excluded. Runs sample only the intervening bytes,
with the same byte and run limits. Prefix, runs and suffix do not overlap,
including after a short read. `requested_size`, `size` and `read_complete`
describe the read extent; an incomplete read has a null `sha256`.

One slot's dump is below 160 KiB (163840 bytes) when serialized as UTF-8 JSON
with standard separators and without indentation, for the supported 32-bit
slot addresses and sizes. This bound includes two windows of up to 16384
bytes each, their 4096-byte raw prefixes and bounded run samples, vector
and trailer decoding, and the maximum 512 sector runs. Report indentation
adds whitespace. Window summaries describe each window independently.

`runs` retains the first 512 consecutive groups of sectors with matching
actual sector size, declared sector size, geometry source and `all_erased`.
Each run has `first_index`, `count`, the first sector's `address` and
`offset`, total covered `size` in bytes, per-sector `sector_size`,
`declared_sector_size`, `geometry_source` and `all_erased`. Expand a run by
adding `sector_size` to its address and offset for each of its `count`
sectors. A clipped sector at a slot edge forms a separate run when its
actual size differs. `run_count` counts every run; `runs_truncated` says
whether any runs were omitted. Sector totals include omitted runs.

The summary's `sector_size` is the fallback granularity.
`geometry_source` identifies `profile_declared`, `modeled_backend` or
`fallback_page_size`; `geometry_approximate` also marks gaps in declared
geometry. Runs covering such gaps have `geometry_source: fallback_gap`.
Declared regions are listed once for the row under
`postmortem_partition_dump.sector_geometry.regions`. The summary retains
at most 512 runs and exact sector totals. An entirely erased uniform slot
occupies one run regardless of its sector count.

When `fault_sweep.recovery_coverage` is enabled, `recovery_coverage` (and
`summary.runtime_sweep.recovery_coverage`) reports `basic_block_summary`,
`function_summary`, `line_summary`, `functions[]` (including
`uncovered_basic_blocks` and `uncovered_block_addresses`), `lines[]`,
`coverage_by_boot[]`, `recording_overhead`, and `state_search` coverage progression;
see [Recovery coverage](#recovery-coverage) for the field-by-field reference.

The ordered `<kind>` identifiers are `single_cut_program`,
`single_cut_erase`, `state_search_single_cut`,
`state_search_single_cut_erase`, `two_cut_grid`, `two_cut_pairs`,
`two_cut_state_search`, `n_cut_explicit`, `deeper_cut`, `multi_fault`, `cascading`,
`glitch_instruction_skip`, `read_fault`, `control`, and `other`.

The report counts a planned point and its returned row under the same
kind. For example, `command_drop` and all five OTP faults count as
`single_cut_program`. For a single cut, the row's explicit `operation_kind`
takes precedence over the fault code.

With `fault_sweep.require_evaluated_points_per_kind: true`, each requested
kind must have at least one evaluated point. Missing points, skipped points
and infrastructure errors do not count as evaluations.

State-search reuse is assigned by equivalent chain depth; reuse without chain
metadata is conservatively assigned to `two_cut_state_search` and remains
explicit in its `reused` count.

`timeout` is an operational diagnostic, not a mutually exclusive disposition.
When cycle 0 has a concrete result but a later required boot cycle times out,
the point counts in both `timeout` and `evaluated`; it also counts in `issues`
when the concrete initial result meets the verdict's issue predicate. An
initial timeout has no concrete observation, so it counts in `timeout` but not
in `evaluated` or `issues`. Thus the status columns do not sum to `run`; for
each kind, `issues <= evaluated <= run`, while `missing` is computed from
`requested`, `run`, `reused`, and `skipped`.

Infrastructure errors remain point-wide. If any required boot cycle ends in an
infrastructure error, including a follow-up after a concrete initial result,
the point counts in `infrastructure_error`, not `evaluated` or `issues`, and
the campaign remains incomplete.
An unresolved cycle-0 budget remains labeled `effective_outcome: timeout` even
when the row also retains independent infrastructure evidence. A missing or
generic runner error kind becomes `timeout`, while a specific kind such as
`wall_timeout` remains intact. A later timeout receives the judged follow-up
exemption only when cycle 0 contains a concrete terminal observation. If the
row independently records an infrastructure error, the later timeout does not
replace its `infra_error` outcome or specific error kind. Missing and `unknown`
initial outcomes remain incomplete timeout points.

The compatibility fields `total_fault_points`, `bricks`, `issue_points`, and
`brick_rate` remain under `summary.runtime_sweep`. They count only the main
runtime sweep's injected points across its configured fault mechanisms. They
exclude controls, multi-fault follow-on results, and terminal-error campaign
results. New consumers should use `point_counts`, whose `sources` array names
the included campaigns.

Use `scripts/render_results_html.py` to render the JSON as a browsable HTML report.

## CBMC bridge: formal verification to fault injection

`scripts/cbmc_to_profile.py` converts CBMC counterexamples into tardigrade profiles. The pipeline: CBMC proves a fault sequence _could_ cause corruption at the source level, then tardigrade runs the compiled firmware under that sequence to confirm whether it manifests in practice.

### Workflow

1. Write a CBMC harness that models your metadata parser with nondeterministic NVM contents.
2. Run CBMC to get a counterexample (JSON or XML output).
3. Convert to a tardigrade profile:

```bash
python3 scripts/cbmc_to_profile.py \
    --cbmc-output cbmc_output.json \
    --template    my_base_profile.yaml \
    --address-map address_map.yaml \
    --meta-size 16 \
    --output      /tmp/cbmc_generated.yaml
```

4. Run the generated profile:

```bash
python3 scripts/audit_bootloader.py --profile /tmp/cbmc_generated.yaml --output /tmp/cbmc_audit.json
```

The tool extracts byte-level array assignments from the counterexample trace, maps them to absolute flash addresses using the address map, and injects them as `pre_boot_state` writes in a copy of the template profile.

### Address map

Maps CBMC symbolic variable names to flash addresses:

<!-- docs-test: skip=true reason="CBMC address_map.yaml input file, not a profile" -->
```yaml
# address_map.yaml
meta_bytes: 0x00080000
header: 0x00040000
```

For a single destination, CBMC uses `--meta-base` first, then the address
of the matched array in `--address-map`, then the highest slot end in
`memory.slots`. If none gives a base, supply `--meta-base` or a map for
the array.

To split one array across destinations, use the ordered `regions` list
shown under [Converting crashes to profiles](#converting-crashes-to-profiles).
A CBMC region map cannot be combined with variable addresses or
`--meta-base`. Within the `--meta-size` window, unassigned bytes in a
written word are zero and wholly unassigned words are skipped. At least
one assigned byte must fall inside the mapped regions. Replay output uses
the same writes and omits `source.meta_base` for region maps.

### Dry run

Use `--dry-run` to see the generated profile without writing files:

```bash
python3 scripts/cbmc_to_profile.py \
    --cbmc-output cbmc_output.json \
    --template    template.yaml \
    --address-map address_map.yaml \
    --output      /tmp/out.yaml \
    --dry-run
```

See [`examples/cbmc_bridge/`](../examples/cbmc_bridge/) for a complete worked example with a buggy metadata parser, CBMC harness, pre-generated counterexamples, and address maps.

## Fuzzer integration

Tardigrade bridges the gap between fuzz testing and fault-injection analysis. The pipeline: a fuzzer (libFuzzer, AFL, honggfuzz) finds crash inputs that break your header parser, then `fuzz_crash_to_profile.py` converts each crash into a regression profile that tardigrade runs under full emulation with fault injection.

### Template harness

`harnesses/fuzz_ota_header_template.c` is a generic libFuzzer harness for OTA image header parsers. Adapt it for your bootloader:

1. Replace the header struct and `parse_image_header()` stub with your real parser.
2. Add post-parse invariant checks (size bounds, version constraints, flag consistency).
3. Build and run:

```bash
clang -g -O1 -fsanitize=fuzzer,address \
    -I/path/to/your/include \
    harnesses/fuzz_ota_header_template.c \
    /path/to/your/header_parser.c \
    -o fuzz_ota_header

mkdir -p corpus
./fuzz_ota_header corpus/ -max_len=512
```

Seed the corpus with a known-good header binary for faster coverage.

### Converting crashes to profiles

`scripts/fuzz_crash_to_profile.py` is a standalone CLI tool (usable outside tardigrade) that takes crash inputs and produces regression profiles.

**Single crash:**

```bash
python3 scripts/fuzz_crash_to_profile.py \
    --crash-input crashes/crash-abc123 \
    --base-profile profiles/my_bootloader.yaml \
    --address-map address_map.yaml \
    -o profiles/regression/fuzz_crash_abc123.yaml
```

**Batch mode** (process all crashes in a directory):

```bash
python3 scripts/fuzz_crash_to_profile.py \
    --crash-dir crashes/ \
    --base-profile profiles/my_bootloader.yaml \
    --address-map address_map.yaml \
    --output-dir profiles/regression/
```

The tool auto-detects AFL (`id:NNNNNN`) and libFuzzer (`crash-*`, `oom-*`, `timeout-*`) naming conventions.

#### Injection modes

`--mode pre_boot_state` (default): Crash bytes are mapped to NVM addresses via the address map and injected as `pre_boot_state` writes. Use this for metadata/trailer corruption.

`--mode staging_image`: Crash bytes replace the staging image binary. Use this for malformed firmware image testing -- the bootloader should reject the image and stay on the exec slot.

#### Address map

Describes how to partition sequential crash bytes into flash memory regions:

<!-- docs-test: skip=true reason="fuzzer address_map.yaml input file, not a profile" -->
```yaml
# address_map.yaml
regions:
  - name: metadata
    address: 0x00080000
    size: 16
  - name: header
    address: 0x00040000
    size: 256
```

Both fuzzer converters and CBMC consume regions in list order, packing
each region into little-endian 32-bit words. A partial final word in each
region is padded with zeros. Bytes beyond the last region are ignored.
Addresses and sizes can be integers or numeric strings such as `"0x1000"`.

Without regions, the fuzzer converters start at `--meta-base` or the
highest `base + size` in `memory.slots`. If the template has no complete
slot, supply `--meta-base` or `--address-map`. This applies to batch
conversion too. Staging images need no metadata base.

#### Generated profile structure

Each generated profile includes:

- `fuzz_metadata` block with crash SHA-256, file name, size, fuzzer type, and generation timestamp
- `pre_boot_state` writes (pre_boot_state mode) or modified `images.staging` path (staging_image mode)
- `expect.should_find_issues: true` (override with `--no-expect-rejection`)

### fuzz_corpus profile field

Profiles can declare a `fuzz_corpus` directory containing fuzzer inputs to use as staging images in batch mode:

```yaml
fuzz_corpus: corpus/crashes/
```

This is an optional field for documenting the corpus associated with a profile. To run a crash corpus through the audit pipeline, use either:

```bash
python3 scripts/fuzz_corpus.py convert \
  --crash-dir corpus/crashes/ \
  --base-profile profiles/my_bootloader.yaml \
  --output-dir profiles/regression/

python3 scripts/audit_bootloader.py \
  --profile profiles/my_bootloader.yaml \
  --fuzz-crash-dir corpus/crashes/ \
  --output results/fuzz_regression_audit.json
```

### Legacy bridge

`scripts/fuzz_to_profile.py` is the original simpler converter. It still works and is tested, but `fuzz_crash_to_profile.py` is preferred for new workflows -- it adds crash metadata, batch mode, staging-image injection, and auto-detection of fuzzer types.

## Scenarios

`scripts/run_scenario.py` runs multi-step discovery sequences — each step is a profile sweep with optional overrides. Define scenarios in `scenarios/`:

<!-- docs-test: skip=true reason="multi-step scenario file for scripts/run_scenario.py, not a profile" -->
```yaml
# scenarios/mcuboot_upgrade_then_revert.yaml
schema_version: 1
name: mcuboot_upgrade_then_revert
base_profile: profiles/mcuboot_head_upgrade.yaml
steps:
  - id: upgrade
    kind: audit
  - id: revert
    kind: audit
    base_profile: profiles/mcuboot_head_revert.yaml
    profile_overrides:
      fault_sweep:
        fault_types: [power_loss, bit_corruption]
```

```bash
python3 scripts/run_scenario.py \
  --scenario scenarios/mcuboot_upgrade_then_revert.yaml \
  --quick \
  --workers 2 \
  --output /tmp/mcuboot_scenario.json
```

An `assert` step can select a list element by zero-based index, as in
`steps.upgrade.report.runtime_sweep_results[0].boot_slot`. A field set to
`null` passes `exists`. A missing field or a negative or out-of-range index
fails `exists`. The command checks every assertion path before the first
step runs. An empty, non-numeric or unterminated index produces one
`SCENARIO ERROR` line on stderr identifying the assertion and path.

The command writes a report and exits `0` when all steps pass or `1` for a
failed verdict or assertion. A malformed scenario or replay file
(`SCENARIO ERROR`) or a profile that cannot be loaded (`PROFILE ERROR`)
produces one error line on stderr and exit status `2`. Interrupting a run
with Ctrl+C gives status `130`. SIGTERM gives status `143`.

If an audit or replay step writes a report, the scenario records its
`exit_code` and runs the remaining steps. After writing the scenario report,
the command exits `3` if any audit ended with an infrastructure failure,
otherwise `124` if any audit timed out. Both take precedence over exit `1`.
A later assertion that accepts the verdict cannot override either status.

If an audit exits with a status other than `0` or `2` and writes no report,
the scenario stops. One `INFRASTRUCTURE FAILURE` line on stderr identifies
the step and the audit's exit status. The command exits `124` for an audit
timeout and `3` for any other such failure.

Pass `--quick` (typically under 1 minute) or bound each step with `--fault-start` / `--fault-end` during development; dropping `--quick` runs full sweeps across every step (30+ minutes for two-step power-loss + bit-corruption campaigns).

## Running sweeps

See [Performance and speed tuning](performance-tuning.md) for a diagnostic
guide to speeding up sweeps and recovery state searches, and
[Performance measurement and budgets](performance-budgets.md) for
`tardigrade perf` instrumentation.

### Parallel workers and CLI campaign overrides

`--workers N` distributes fault points across N Renode instances (round-robin
interleaved on ordinary sweeps, or concurrent frontier workers with serial
commit order on `state_search`). Pass `--workers=profile` (or omit `--workers`)
to defer to `state_search.workers` / `fault_sweep.workers`, or pass
`--workers=auto` for memory-aware worker sizing (see
[Memory per worker and `workers: auto`](performance-tuning.md#memory-per-worker-and-workers-auto)).

See the [audit options](cli-reference.md#tardigrade-audit) for campaign
overrides. For example, the following run gives each fault point a wall-clock
budget across all its boot cycles. A point that exceeds its budget records
`wall_timeout` so the batch can continue.

```bash
python3 scripts/audit_bootloader.py \
    --profile profiles/mcuboot_head_upgrade.yaml \
    --workers 4 \
    --point-budget-s 60 \
    --output /tmp/mcuboot_upgrade.json
```

### Self-test parallelism

Pass `--jobs N` to `scripts/self_test.py` to run independent profiles in
parallel across N worker slots (`python3 scripts/self_test.py --quick --jobs 2`).

### Docker

If you don't have `renode-test` installed locally, use the Docker backend with
the lightweight runner image (`tardigrade-runner:1.17.1`, shared with
`./demo --docker` and exported reproducer bundles):

```bash
python3 scripts/audit_bootloader.py \
    --profile profiles/mcuboot_head_upgrade.yaml \
    --renode-test docker://tardigrade-runner:1.17.1 \
    --output /tmp/mcuboot_head_upgrade.json
```

Build the public, digest-pinned runner image from the repository root with
`docker build --platform linux/amd64 -f docker/runner.Dockerfile -t tardigrade-runner:1.17.1 .`
(for firmware builds that also need the Arm GNU toolchain and CMake, build
`docker/oss-validation.Dockerfile` as `tardigrade-oss-validation`).

### Self-test

`scripts/self_test.py` runs the default defect corpus and verifies each profile
matches its `expect` block. When `scripts/self_test_runtime_manifest.json`
contains `self_test_profiles`, that list is the default corpus. Otherwise the
legacy fallback is every profile with `skip_self_test: false`:

```bash
python3 scripts/self_test.py \
    --renode-test /path/to/renode-test
```

Profiles with `skip_self_test: true` are skipped (typically narrow-window,
campaign, or CI-only profiles that need pre-built assets or produce
inconclusive coverage under quick self-test budgets). Runtime costs in the
manifest may include historical or campaign profiles that are not in the
default corpus.

### Calibration caching

Calibration (running the firmware once to count NVM writes and build a trace) can be cached across runs. To create a cache, pass `--reuse-calibration` with a path that does not yet exist:

```bash
python3 scripts/audit_bootloader.py \
    --profile profiles/mcuboot_head_upgrade.yaml \
    --reuse-calibration /tmp/cal_cache.json \
    --output /tmp/mcuboot_cached.json
```

The key covers the bootloader, firmware and symbol ELFs, images, snapshots,
entry and load addresses, memory layout,
pre-boot state, backend, calibration settings, trace requirements and
effective calibration Robot variables.
The runner identity includes its available version and binary hashes, or the
Docker image digest or locally resolved image ID. A mutable image tag must
resolve to an image ID. `audit --check-only` validates the cache without
looking up the runner or comparing keys.

The audit hashes the selected platform, its reset overlay and each local
description reached through `using`, including files outside `platforms/`.
It looks beside the including description first, then under the repository
root. Monitor scripts use the working directory for relative `include`
and `i` paths. Use an absolute path to select a specific local script.
The runner identity covers named files supplied by the Renode installation.
Unrelated platform descriptions and monitor scripts do not affect reuse.

The key covers runtime code, peripheral sources and files referenced by
the Robot suite, platform initialization, monitor scripts and setup scripts.
It tracks included scripts, platform and image loads, `ApplySVD` files, local
Python imports and literal Python file reads. For an `update_sequence` it
includes images and setup scripts through the start of the fault-injection
phase. Clean phases before that point run the state probe and can run
boot-cycle hooks and cycle analysis. The key covers those scripts and their
dependencies, including hooks inherited from the profile.

Runs with the same calibration inputs and trace requirements can share a
cache across fault selections. The key excludes the chain corpus, resume
checkpoint, state-search settings, recovery coverage, per-point torn-word
modes, probe configuration and per-fault success criteria, whether passed
inline or by file. Hooks and probes used only after calibration, host-side
invariant providers and the separate partial-staging image are also outside
the key. Multi-component sweeps calibrate components separately without
reading or writing this cache.

The audit resolves monitor variables set by the suite and literal script
assignments. If it encounters an unknown variable, a computed input path,
a remote URL or Python it cannot parse, it names the source and construct,
calibrates and skips cache reads and writes. With `--reuse-calibration-sha256`
it refuses the run because it cannot verify a matching key.

The audit does not execute user scripts when computing the key. Arbitrary
code can hide dependencies, for example by passing a filename through a
custom helper. Omit `--reuse-calibration` when those inputs can vary.

Version 9 requires the recorded calibration notice aggregate, including when it
is empty, and `writeback_capacity`: the observed buffer capacity for writeback
calibration, or `null` for direct durability. Earlier versions are refused with
a regenerate message.

Cache files use JSON schema version 10 with a 256 MiB input limit, bounded
counters, per-artifact digests, and agreement checks between CSV and binary
traces. Exact MRAM program traces and writeback barrier diagnostics are also
validated. A missing unpinned cache or a key mismatch on an authenticated
or explicitly trusted unsigned cache triggers fresh calibration and saves
the new result.
The loader refuses invalid schemas or traces, caches that record a
`RunFor` infrastructure error, and pinned caches that are missing or fail
either the digest or key check. A valid cache bypasses calibration. The
audit still runs its configured control and fault points.
The cache retains `calibration_capped` as a boolean. Automatic runs refuse
cached cap-limited counts using that field. Older cache versions require
regeneration because they do not record that distinction.

A calibration cache can determine which fault points run, so an existing cache
is trusted input. When `audit_bootloader.py` saves a cache, it writes a
`<cache>.hmac` companion signed with a per-user private HMAC key resolved in
this order:

1. `TARDIGRADE_CALIBRATION_HMAC_KEY_FILE` (explicit key file path),
2. `$XDG_STATE_HOME/tardigrade/calibration_hmac.key`,
3. `~/.local/state/tardigrade/calibration_hmac.key`.

Subsequent runs under the same key authenticate and reuse the cache
automatically without extra flags. When running consecutive disposable
containers (`docker run --rm -e HOME=/tmp -v <out>:/out ...`) that share an
output directory, mount a private host state directory **outside** the shared
output directory and point `TARDIGRADE_CALIBRATION_HMAC_KEY_FILE` at it so the
key persists across containers without ever being written into `<out>`:

```bash
docker run --rm \
    --user "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e TARDIGRADE_CALIBRATION_HMAC_KEY_FILE=/state/calibration_hmac.key \
    -v "$PWD":/workspace -w /workspace \
    -v /path/to/private-state:/state \
    -v /path/to/out:/out \
    tardigrade-runner:1.17.1 \
    python3 scripts/audit_bootloader.py \
    --profile profiles/mcuboot_head_upgrade.yaml \
    --reuse-calibration /out/cal_cache.json \
    --output /out/audit.json
```

If disposable containers cannot persist an external key directory and no
`--reuse-calibration-sha256` pin is requested, pass
`--recalibrate-on-unauthenticated-cache` to treat an unauthenticated existing
cache as a cache miss: Tardigrade warns on `stderr`, discards the unverified
cache file and its `.hmac` companion (never trusting unverified contents), runs
a fresh calibration, and writes a freshly signed cache. Pinned
`--reuse-calibration-sha256` runs always fail closed even if
`--recalibrate-on-unauthenticated-cache` is also set.

Alternatively, loading a cache across a trust boundary can pin a SHA-256
obtained through a trusted channel:

```bash
python3 scripts/audit_bootloader.py \
    --profile profiles/mcuboot_head_upgrade.yaml \
    --reuse-calibration /tmp/cal_cache.json \
    --reuse-calibration-sha256 "$CACHE_SHA256" \
    --output /tmp/mcuboot_cached.json
```

Here `CACHE_SHA256` is the digest recorded when the trusted producer published
the cache, not a digest read from the same untrusted artifact source.

or an explicit opt-in for a private local cache:

```bash
python3 scripts/audit_bootloader.py \
    --profile profiles/mcuboot_head_upgrade.yaml \
    --reuse-calibration /tmp/cal_cache.json \
    --trust-unsigned-calibration-cache \
    --output /tmp/mcuboot_cached.json
```

Do not use the unsigned option for shared CI caches, pull-request artifacts, or
paths writable by another user or job. A digest fetched alongside an untrusted
cache is not a trust anchor; pin it in reviewed configuration or carry it over
a separately authenticated channel.

The cache also preserves the write, erase, and exact-program
`*_call_context.txt` companions beside their trace CSVs. Each companion has an
independent digest and is restored with the same filename convention, so chain
corpus replay and `state_search.first_cuts.mode: keys` keep exact call-context
resolution under `--reuse-calibration`. The loader rejects a companion without
its parent trace, malformed or non-UTF-8 records, duplicate or unknown indices,
and digest mismatches.

#### Cached calibration trace CSV columns

The emulator exports calibration traces with the CSV headers below. Host
analysis, replay and cache validation use the same column definitions.

Program trace widths are powers of two from 1 through 1048576 bytes. In
model integer records, the value holds the first `min(width, 8)` bytes of
that unit in little-endian order. Exact program traces carry the complete
unit bytes. Persistent-store records describe CPU stores and support only
1, 2, 4 or 8 bytes; wider observed stores are refused with address and PC
before a partial store record can be emitted.

Model write records have index, offset and value, with optional width and
then PC. Colon records carry the optional hexadecimal PC; CFI program records
use commas. Call contexts are separate records keyed by program index, rather
than extra program fields. A persistent store carries its completed-program
and completed-erase boundaries, offset, value, width and PC. Missing numeric
fields, unknown suffixes and two-field program records are refused. PC and
call-context metadata do not become replay operands.

- **Clean write trace (`write_trace.csv`)**:
  - Accepted headers:
    - `write_index,flash_offset,value`
    - `write_index,flash_offset,value,width`
    - `write_index,flash_offset,value,pc`
    - `write_index,flash_offset,value,width,pc`
    - `write_index,flash_offset,value,width,pc,kind,erases_at`
  - Column rules: `write_index` (`1..0xFFFFFFFF`, strictly increasing), `flash_offset` (`0..0xFFFFFFFF`), `width` (optional column; when present, every row must be a positive power of two in `1..1048576`), `value` (`0..(1 << (width * 8)) - 1` when `width` is present, otherwise `0..0xFFFFFFFF`), and `pc` (optional column; when present, each cell is either empty when no PC was recorded for that event or a non-zero 32-bit unsigned address in `1..0xFFFFFFFF`). When the native binary companion (`write_trace.bin`) is present, its `<III` records `(write_index, flash_offset, value)` must match the CSV row-for-row and every `width` (when present) must be `4`.
  - In the mixed format, `kind` is `write` or `store`. For a program,
    `write_index` retains its positive program index and `erases_at` is empty.
    For a store, `write_index` is the number of completed programs (zero before
    the first), and `erases_at` is the number of completed erases. Stores can
    repeat a boundary and retain source order there. They require a width of
    1, 2, 4 or 8 bytes. Both boundaries must agree with the program and erase
    traces. These entries describe persistent changes without a program or
    erase operation; no cut can select them. A mixed trace uses CSV replay
    and has no native binary companion. Caches refuse a binary companion
    that would omit stores.

- **Clean erase trace (`erase_trace.csv`)**:
  - Accepted headers:
    - `erase_index,flash_offset,writes_at_this_point,erase_size`
    - `erase_index,flash_offset,writes_at_this_point,erase_size,pc`
  - Column rules: `erase_index` (`1..0xFFFFFFFF`, strictly increasing), `flash_offset` (`0..0xFFFFFFFF`), `writes_at_this_point` (`0..0xFFFFFFFF`), `erase_size` (`0..0xFFFFFFFF`), and `pc` (optional column; empty or `1..0xFFFFFFFF`). When the native binary companion (`erase_trace.bin`) is present, its `<III` records `(writes_at_this_point, flash_offset, erase_size)` must match the CSV row-for-row.
- **Exact MRAM program trace (`program_trace.csv`)**:
  - Accepted headers:
    - `write_index,program_address,offset,width,intended_hex,pre_program_hex,post_program_hex,faulted`
    - `write_index,program_address,offset,width,intended_hex,pre_program_hex,post_program_hex,faulted,pc`
  - Column rules: `write_index` (`1..0xFFFFFFFF`, strictly increasing), `program_address` and `offset` (`0..0xFFFFFFFF`, consistent constant `program_address - offset` base across rows, and span within `2^32`), `width` (`1..1048576`), `intended_hex` / `pre_program_hex` / `post_program_hex` (lowercase/uppercase hex strings of exact length `2 * width`), `faulted` (`false` in clean calibration traces), and `pc` (optional column; empty or `1..0xFFFFFFFF`). When both `write_trace.csv` and `program_trace.csv` are cached together, their counts, indices, offsets, widths, and PCs must agree.

Any other header or out-of-range value is rejected when saving or loading a calibration cache.

##### Flash write and erase traces

Each row must have exactly the fields listed in its header. A write value
cannot be blank. If the header includes a write width or a count of writes
at each erase, every row must supply it. The count may stay the same or
increase from one erase to the next. An empty `pc` cell means no PC was
recorded.

Host analysis and emulator replay accept strictly increasing indices starting
at zero or above. If the `erase_index` column is absent, they number erases
from one in file order. They accept `write_width` or `length` in place of
`width`. If the trace omits the width column, the width remains unspecified
until replay can verify it against the backend. Use only one name for each
column.

- **Host analysis** also accepts `offset` for `flash_offset` in erase traces
  and `writes_at`, `write_index` or `write_count_at_erase` for
  `writes_at_this_point`. If the count column is absent, the host marks
  erase timing as unknown and annotates erases in file order. An inline
  `call_context` takes precedence over the companion file.
- **Emulator replay** requires `writes_at_this_point` to place erases among
  writes. Ordinary replay and host analysis use the backend page size when
  `erase_size` is omitted, blank or zero. Writeback replay requires an
  explicit positive `erase_size`. Replay reads call context from a companion
  file.
- **Calibration cache reuse** requires the headers listed above and separate
  companion files for any call context. An invalid row prevents restoration
  of all traces, even if the cache key differs from the current run's key.
- **The `distinct_states` planner** requires consecutive indices starting at
  one, an explicit `width` for each write, and `writes_at_this_point` and a
  positive `erase_size` for each erase. It accepts an inline `call_context`
  column but uses only the operation data.

##### Exact MRAM program traces

All stages check the recorded bytes, `faulted` marker and `pc` against the
column rules above. Both the address and the offset of every byte must fit
in 32 bits. The last byte may be at `0xffffffff`. Subtracting `offset` from
`program_address` must give the same non-negative base address on every row.

- **Host analysis and PC lookup** need only the observed events. For coverage,
  trace digests, recovery explanations and PC lookup in the emulator, indices
  must be positive and strictly increasing but may have gaps. Widths from
  1 to 1,048,576 bytes are valid without alignment or power-of-two restrictions.
- **Emulator replay, calibration cache reuse and the `distinct_states`
  planner** require consecutive indices starting at one. Each width must be
  a power of two, and each offset must be a multiple of that row's width.
  Replay needs every program leading up to the cut, so cache validation
  rejects an incomplete sequence or a partial unit before reuse. Replay and
  the planner also require the width to match the configured program unit
  when that unit is known.

### Quick mode with heuristic points

The experimental MCUboot state evaluator is disabled by default for CLI runs.
Pass `--allow-mcuboot-state-evaluator` only after reviewing the profile and
campaign assumptions. It is intended for explicitly reviewed bulk-write
campaigns; direct API callers can opt in with `allow_state_evaluator=True`.

By default, `--quick` selects the first, middle, and last distinct first-cut
state independently for each enabled fault family or selector in single-cut
campaigns containing only `power_loss`, `interrupted_erase` and `swap_progress`.
The eligible states belong to operations whose completion or interruption
changes persistent state. Repeats that change neither do not affect the ranking.
Each state is represented by its first candidate operation, after range filters.
If there is no eligible state, the first candidate is retained.
Program indices retain every operation.
Writeback states contain committed writes and completed erases; buffered writes
are discarded using the observed buffer capacity. Torn-mode override points
within the requested range are retained in addition to the smoke selection.

This state grouping requires width-explicit calibration traces and a modeled
first-cut state. Other fault families, recovery-fault campaigns, and campaigns
with an adjacent torn word, retained memory, an explicit backup-domain setting,
wear, marginal operations or an update sequence use first, middle and last
operation indices. Mixed campaigns can run more than three points.
Set `quick_use_heuristic: true` in `fault_sweep` to use the
heuristic-selected set for write-indexed faults when an address-bearing write
trace is available; the ordinary three-point reductions are then not applied to
other enabled families either. If no address-bearing trace is available,
Tardigrade prints a note to stderr and applies the ordinary `--quick`
three-point reduction per family:

```yaml
fault_sweep:
  quick_use_heuristic: true
  max_heuristic_points: 64
```

`max_heuristic_points` sets the target point budget for the write-indexed
heuristic output (default 2000 for full sweeps; set to `null` to disable the
cap entirely). With the default `heuristic.preserve_critical_tiers: true`, only
tiers 2 and 3 are trimmed to meet the budget — tier-0 writes, tier-1 writes,
and the first and last write points are always retained even when they exceed
`max_heuristic_points` (for example, `max_heuristic_points: 64` with 100 tier-1
writes still plans those 100 tier-1 points). Set
`heuristic.preserve_critical_tiers: false` when you need a strict upper bound
that also downsamples tiers 0 and 1. With `quick_use_heuristic: true` and an
address-bearing trace, it controls that portion of the quick campaign; other
enabled families retain their planned sets.

### Heuristic sharding

For large sweep suites in CI, shard across runners:

```yaml
fault_sweep:
  heuristic:
    shard_count: 4
    shard_index: 0 # 0, 1, 2, 3 on separate runners
```

Heuristic sharding partitions only tier-3 bulk writes disjointly across shards
(plus any per-shard `random_tail_budget` picks). The shared core (tier-0,
tier-1, selected tier-2 writes, and the first and last write points) is
included in every shard, so total shard cost and summed per-shard counts
include that shared core once per shard. Each sharded run reports
`shared_core_count`, `shard_exclusive_count`, and
`sharding_scope: "tier3_only_shared_core"` in the heuristic summary.

### Cut rotation across runs

`--max-cuts`, `--fault-step` and `--quick` bound one run by sampling; the cuts
between the samples are reached only by an unbounded run. A rotation instead
divides the complete plan among `count` runs, so a campaign too large for one
night is covered by a fixed number of them:

<!-- docs-test: context=mram_platform -->
```yaml
fault_sweep:
  mram_torn_word: [untouched, uncorrectable, corrupted]
  cut_rotation: { count: 4, index: 0 } # index 0, 1, 2, 3 on successive runs
```

`--rotation-count` and `--rotation-index` override the profile, so a scheduled
job can keep one profile and pass the run number. A cell is one `power_loss`
program cut or `interrupted_erase` cut taken under one torn-word mode. With
`position` the rank of a cut
among its kind's planned cut indices and `mode_position` the rank of the mode
in the profile's list (a profile with a single mode has one), the cell
belongs to run `(position + mode_position) % count`. One run therefore takes
a cut under at most one mode, no two runs share a cell, and the `count` runs
together take every planned cut under every listed mode. With three modes and
`count: 4`, each run takes three quarters of the cuts. Mode weights do not
apply: the rotation gives every mode every cut. Nothing is drawn at random,
so a run's slice depends only on the plan and its index.

The rotation divides the plan the run would otherwise make, after the
profile's sweep strategy, `fault_sweep.points`, `--fault-step`, the range
options and `--max-cuts`. `count` must be at least the number of listed modes.
The plan may hold only those two fault types: a plan with another mechanism
(`bit_corruption` on the same programs, a `phase2_fault` pair, a chain of
cuts, a non-operation fault) or with no cut at all is refused before any fault
point runs, because its rows could not be credited to cells. The rotation is
also refused with `--quick`, with torn-word overrides (it assigns every cut's
mode), with `sweep_strategy: distinct_states`, with recovery-state search,
which has its own [shards](#shards), with `marginal_operations` (a marginal
operation completes and then decays, so its row is not a torn cut), outside
`evaluation_mode: execute`, with `--robot-var` (a variable set outside the
profile is not part of the rotation's identity), when calibration saved no
trace for a kind of operation it divides, and for a multi-component profile,
whose components each plan their own sweep. It is refused as well with
`--no-trace-replay`, `memory.retained_regions` and `memory.vbat_present`,
which make every cut run live: a rotated run is credited for the calibrated
operations, and only a cut state rebuilt from the calibration trace is known
to follow them. For the same reason the runtime stops a rotated run before
its first fault point when the memory backend is one whose cuts it runs live
(a command controller such as `nvm_ctrl`) or when no calibration trace
reached it. These checks apply to the
effective settings, after command-line overrides. The mode count is checked
when the plan is built, which is after calibration unless a cached
calibration is used.

Each report records `summary.cut_rotation`: `count`, `index`, `modes` (or
`scalar_mode`, the single mode in force when the profile lists none),
`campaign_sha256`, `operations_sha256` for programs and for erases, per
operation kind its `fault_type`, every planned cut index (`cuts`) and the cuts
this run took (`selected`), and `plan_sha256`. `campaign_sha256` covers the whole effective profile as it
stands after command-line overrides (stimulus, reset, fault and wear settings,
seeds, boot cycles and the rest, including whether each volatile region
states its reset contents) and the contents of every file the profile
names: the firmware and images, setup scripts, hooks, probes, the platform
and reset images. It leaves out the rotation index and the profile's own
path, and it does not follow imports made by those scripts.
`operations_sha256` covers every traced field of the calibrated operations:
index, offset, value and width of each write, the exact program trace where
the model exports one (address, width and the bytes before and after), and the
offset, size and position among the writes of each erase. Both kinds are part
of the identity whichever kind the rotation cuts, because an erase between two
programs changes what a program cut leaves; a rotation is refused when
calibration counted operations of a kind and saved no trace for it, when a
trace holds fewer operations than the plan's highest cut, when the erase
trace holds fewer erases than calibration counted or does not place each
erase among the writes, and when an erase is placed after more writes than
the program trace holds.
`plan_sha256` covers both digests, the count, the modes or the single mode,
the mechanism of each kind and every cut; it does not cover the index. A row
of a rotated run records the mode that cut it also when the profile lists a
single mode. Two runs belong to the same rotation when it matches, so
runs of other firmware, of another single mode, or of a build whose writes
moved are never merged into one rotation.

`debug` and `export-repro` replay a cut of a rotated or list-mode report under
the mode its row records, not under a mode drawn again from the reloaded
profile. A `--reproduction` block passed with the report resolves to its row.
A cut of a rotated run that has no row behind it (the block alone with a
profile that sets `cut_rotation`, or a block the rotated report holds no
single row for) is refused, because the rotation assigned its mode by the
run's index. The per-cut mode map of a large plan is passed to the emulator
in a file once it passes 64 KiB.

`tardigrade merge-cut-coverage` builds the cumulative picture from those
reports:

```bash
tardigrade merge-cut-coverage --output coverage.json night-*.json
tardigrade merge-cut-coverage --output coverage.json coverage.json night-5.json
```

It accepts audit reports of rotation runs and summaries it wrote earlier, so
a summary can be carried from run to run. For each rotation (one per
`plan_sha256`) the summary gives `runs` and `missing_runs`, per kind and mode
the number of cells `judged`, `missing` and with `findings`, and the cut
indices behind those counts under `judged`, `findings`, `unjudged` and
`missing`. Only a row of the kind's own fault type, at a cut and mode its run
was assigned, credits a cell; any other row is counted in the run's
`rows_outside_rotation`. A cell is judged when every such row in a run was cut
and judged; a row that ended in an infrastructure failure, a timeout on its
first boot or a skip leaves its cell under `unjudged` until a rerun of that
index judges it. So does a row whose cut ran live instead of being rebuilt
from the calibration trace (`signals.trace_replay_mode` other than `python`
or `native`): nothing shows that the operations it interrupted were the
calibrated ones. Such rows are counted in the run's `rows_cut_live`. A
finding is a judged row whose `failure_category` is `fault_finding` or
`invariant_violation`. Each entry of `runs` counts the
cells of that slice that are judged and unjudged in the cumulative sets, so
complementary reruns of one slice add up. `complete` is true when the set of
cells minus the judged set is empty, and `--require-complete` makes the
command exit `1` otherwise. Reports of different rotations in one merge are
kept as separate entries. An input whose recorded identity does not match its
`plan_sha256`, a summary that lists a cut, kind or mode outside its rotation,
and a summary that lists a cell whose run is not among its `runs` are
refused. So is a summary whose `version` is not `3`: nothing in it says its
cells were judged on cuts rebuilt from the calibration trace, and it has to be
merged again from its audit reports. A row that records another mode than its
cell's, or none, and a row of a marginal operation do not credit a cell.

## Profile checklist

Before submitting a profile:

1. Does `--quick` pass? (small per-family smoke campaign by default)
2. Does the control run (fault_at=0) boot successfully?
3. Is `flash_backend` set to the correct sysbus peripheral name?
4. Are slot addresses and sizes correct for your linker script?
5. Is `write_granularity` correct for your NVM technology?
6. Does `expect.should_find_issues` match your expectation?
7. For differential testing: do you have both broken and fixed ELFs?

## ESP-IDF OTA profiles

ESP-IDF uses a dual-sector otadata partition to track which OTA app slot to boot. Each sector contains a 32-byte `esp_ota_select_entry_t` with a sequence number, OTA state, and CRC-32. The bootloader selects the entry with the highest valid `ota_seq` and maps it to a slot index via `(ota_seq - 1) % num_slots`.

Tardigrade ships a standalone model of this algorithm
(`examples/esp_idf_ota/esp_idf_ota.c`) that compiles to a Cortex-M4 ELF running
on the `cortex_m4_flash_fast.repl` platform. It contains no ESP-IDF code and
implements only the behavior needed for fault-injection testing.

### otadata layout

The otadata partition is two 4KB sectors, each starting with:

| Offset | Size | Field     | Description              |
| ------ | ---- | --------- | ------------------------ |
| 0      | 4    | ota_seq   | 1-based sequence number  |
| 4      | 20   | seq_label | Unused (0xFF from erase) |
| 24     | 4    | ota_state | State enum (see below)   |
| 28     | 4    | crc       | CRC-32 of ota_seq only   |

OTA state values: `NEW` (0), `PENDING_VERIFY` (1), `VALID` (2), `INVALID` (3), `ABORTED` (4), `UNDEFINED` (0xFFFFFFFF).

### Pre-boot state for ESP-IDF

Set up otadata entries using `pre_boot_state`. Each entry needs three writes (ota_seq, ota_state, crc):

```yaml
pre_boot_state:
  # Entry 0: ota_seq=1, VALID
  - { address: 0x000F8000, u32: 0x00000001 } # ota_seq
  - { address: 0x000F8018, u32: 0x00000002 } # ota_state = VALID
  - { address: 0x000F801C, u32: 0x4743989A } # CRC-32 of ota_seq=1
  # Entry 1: ota_seq=2, NEW
  - { address: 0x000F9000, u32: 0x00000002 } # ota_seq
  - { address: 0x000F9018, u32: 0x00000000 } # ota_state = NEW
  - { address: 0x000F901C, u32: 0x55F63774 } # CRC-32 of ota_seq=2
```

Use `examples/esp_idf_ota/gen_esp_idf_images.py otadata` to compute correct CRC values for arbitrary sequence numbers.

### State probe and invariants

The ESP-IDF target adapter (`targets/esp_idf/`) provides a state probe and four invariants:

```yaml
state_probe:
  script: targets/esp_idf/probe.py

invariant_providers:
  - targets/esp_idf/invariants.py
invariants:
  - esp_idf_otadata_crc_integrity # dual-sector CRC: at least one valid after fault
  - esp_idf_pending_verify_gets_aborted # unconfirmed images get ABORTED on reboot
  - esp_idf_active_entry_maps_to_valid_slot # selected slot matches actual boot
  - esp_idf_seq_not_zero # ota_seq=0 would silently select wrong slot
```

The probe reads both otadata sectors, validates CRC-32, determines the active entry, and exposes `replica0_valid`/`replica1_valid` for the built-in `metadata_single_fault_consistency` invariant.

### Security counter boundary campaigns

Use `boundary_campaigns` for logical counter values that are not faults. The
loader derives the physical capacity, resolves named values deterministically,
and materializes ordinary initial-state runs named `<campaign>__<decimal>`.

```yaml
update_sequence:
  - name: stage_and_install
    fault_injection: false
    setup_script: targets/boundary/setup.resc
    success_criteria:
      vtor_in_slot: exec
      expected_image: exec
  - name: follow_up_attempt
    fault_injection: true
    setup_script: targets/boundary/setup.resc
boundary_campaigns:
  - name: synthetic_epoch_capacity
    parameter: candidate_epoch
    type: unsigned_integer
    width_bits: 32
    capacity: {storage_bytes: 64, element_bytes: 4}
    values: [one, capacity_minus_one, capacity, capacity_plus_one, type_max]
    setup_environment: CANDIDATE_EPOCH
    follow_up: {parameter_value: previous, expect: rejected}
```

Capacity may be `{elements: N}`, a fixed-entry array using
`storage_bytes`/`element_bytes`, or bit-packed state using
`storage_bytes`/`bits_per_increment`. Division must be exact. Values are
deduplicated in declaration order; each setup script receives only the
declared environment variable and its canonical decimal value. With a
follow-up relation, candidate `N` is followed by `N - 1`; zero is rejected as
invalid for such a relation. The setup/update hook must also set the fixed
Renode variable `$boundary_acceptance` to exactly `accepted` or `rejected`;
boot success alone is not evidence that an update was accepted. Candidate
follow-ups use an authenticated persistent-memory snapshot (flash plus any
declared OTP array), verified for backend identity, length, and digest before
the follow-up setup runs. Unsupported backends fail closed. Reports group
results by campaign and value and distinguish rejection, correct persistence,
smaller persisted state, lower follow-up acceptance, and setup/infrastructure
failure.
The audit CLI's `--no-assert-verdict` suppresses assertion exits for a boundary
`FAIL`, but never suppresses an `INCONCLUSIVE` infrastructure exit.

### Upgrade vs rollback scenarios

**Upgrade** (`esp_idf_ota_upgrade.yaml`): Entry 0 = seq 1/VALID, entry 1 = seq 2/NEW. Bootloader writes PENDING_VERIFY to entry 1 and boots slot 1. Fault during the state transition tests whether the device falls back to slot 0.

**Rollback** (`esp_idf_ota_rollback.yaml`): Entry 0 = seq 1/VALID, entry 1 = seq 2/PENDING_VERIFY. Bootloader ABORTs entry 1 (app never confirmed) and boots slot 0. Fault during the ABORT write tests whether rollback completes.

### Defect variants

The model supports compile-time defect injection via `-DESP_DEFECT=N`. Each defect produces a separate ELF with a known vulnerability:

| Defect | Name             | What it breaks                                   | Profile                               |
| ------ | ---------------- | ------------------------------------------------ | ------------------------------------- |
| 1      | NO_CRC           | Skips CRC validation, accepts corrupt entries    | `esp_idf_fault_no_crc.yaml`           |
| 2      | SINGLE_SECTOR    | Only reads sector 0, no redundancy               | `esp_idf_fault_single_sector.yaml`    |
| 3      | NO_ABORT         | Skips PENDING_VERIFY abort, no rollback          | `esp_idf_fault_no_abort.yaml`         |
| 4      | NO_FALLBACK      | No fallback to other slot if selected is invalid | `esp_idf_fault_no_fallback.yaml`      |
| 5      | CRC_COVERS_STATE | CRC covers seq+state, breaks after state change  | `esp_idf_fault_crc_covers_state.yaml` |

Guard profiles (e.g., `esp_idf_ota_crc_guard.yaml`) test that the correct implementation handles the defect scenario properly.

The defect counterparts `esp_idf_fault_crc_covers_state_crc_schema_guard.yaml`,
`esp_idf_fault_no_crc_crc_guard.yaml`, and
`esp_idf_fault_single_sector_ss_guard.yaml` expect `control_outcome: wrong_image`.
Their clean boots demonstrate the CRC-schema or slot-selection defect. The
baseline success criteria remain the oracle for both the control and fault
points; an expected defective control permits the sweep to run and its failed
checks produce a firmware `FAIL` verdict.

`esp_idf_fault_no_fallback_fallback_guard.yaml` expects a `no_boot` control
after selecting invalid staging vectors. Its explicit
`calibration_time_slice: "0.02"` lets calibration observe settled metadata writes within the emulation
period. Calibration captures the program trace of this terminal no-boot state
for replay and the selected live cross-checks. The fallback guard continues to
require an exec-slot boot, so the defect produces a firmware finding.
`expect.should_find_issues: true` declares that finding for the described
bricked target.

## Examples to study

| Profile                                                      | Quick smoke flags | What it demonstrates                                                                      |
| ------------------------------------------------------------ | ----------------- | ----------------------------------------------------------------------------------------- |
| `profiles/fault_no_crc.yaml`                                 | `--quick`         | Minimal vulnerable-OTA state-mode profile                                                 |
| `profiles/demo_mcuboot_offset_upgrade.yaml`                  | `--quick`         | Resilient MCUboot execute-mode upgrade with automatic trigger discovery                   |
| `profiles/mcuboot_head_upgrade.yaml`                         | `--quick`         | MCUboot upgrade with image hash, update trigger, sweep-only hash bypass                   |
| `profiles/mcuboot_pr2100_broken_discovery.yaml`              | `--fault-end 10`  | Differential testing (known bug, broken commit; fault points 3–5)                         |
| `profiles/esp_idf_ota_upgrade.yaml`                          | `--quick`         | ESP-IDF upgrade with state probe and otadata invariants                                   |
| `profiles/esp_idf_ota_rollback.yaml`                         | `--quick`         | ESP-IDF rollback with semantic assertions on otadata state                                |
| `profiles/esp_idf_ota_upgrade_confirm_hook.yaml`             | `--quick`         | Boot-cycle hook for confirm-or-rollback                                                   |
| `profiles/zephyr_fcb_raw_internal_rotation_sweep.yaml`       | `--fault-end 25`  | Zephyr FCB sector rotation reproducing known upstream issue #121749 (`w[17]`) |
| `profiles/zephyr_settings_fcb_spi_nor_compaction_sweep.yaml` | `--fault-end 25`  | Zephyr settings-on-FCB compaction reproducing known upstream issues #121749 (`w[19]`) and #122446 (`w[59]`) |

See [zephyr-fcb-settings.md](zephyr-fcb-settings.md) for the Zephyr FCB and
settings-on-FCB targets (pinned at both `36940db938a8` / `v3.7.0` and current
upstream head `06b50e7c66d2`), the `zephyr_fcb_durability` oracle with
kind-qualified `ack_write_boundaries` (`"w[N]"`), and the mapping to upstream
Zephyr issues `#121749` (referencing `#121748`) and `#122446`.

---

<!-- BEGIN GENERATED PROFILE KEY REFERENCE -->
## Complete Profile Key Reference

Generated from `scripts/profile_schema.py` via `python3 scripts/generate_profile_reference.py --write`. Do not edit this appendix by hand; update `scripts/profile_schema.py` and regenerate.

### Raw metadata readers

Keys read directly from profile YAML by tooling outside the runtime sweep:

| Reader | Accepted profile paths |
| --- | --- |
| `export_repro (license)` | `license`, `license_spdx`, `bootloader.license`, `bootloader.license_spdx`, `target_source.license`, `target_source.license_spdx` |
| `export_repro (build_command)` | `target_source.build_command` |
| `self_test` | `skip_self_test` |

### Top-level profile keys

Root keys of a profile YAML document.

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `schema_version` | int | required | always | Profile schema version (currently `1`). |
| `base_profile` | string (path) | none | resolved before validation | Optional parent profile YAML whose mappings merge under this profile. |
| `name` | string | required | always | Unique identifier for the profile. |
| `description` | string | `""` | always | Human-readable description of the audit scenario. |
| `platform` | string (path) | required | always | Path to the Renode `.repl` platform description. |
| `bootloader` | mapping | required | always | Bootloader ELF, entry point, algorithm, and optional provenance/license keys. |
| `memory` | mapping | required | always | SRAM, slot layout, write granularity, page size, erase/retained/volatile regions, and flash timing/wear. |
| `images` | mapping<slot, path> | `{}` | always | Mapping of slot name to firmware binary path. |
| `input_sha256` | mapping<profile key, SHA-256> | `{}` | always | Expected SHA-256 digests of the original input files. For supported keys, see [Pinning image and ELF contents](#pinning-image-and-elf-contents). |
| `pre_boot_state` | list<mapping> | `[]` | always | Explicit 32-bit memory writes applied before the first boot. |
| `update_trigger` | string \| mapping | none | always | Named trigger preset (`auto` opts into automatic trigger discovery in `execute` mode when `pre_boot_state` and `update_sequence` are absent; omitting `update_trigger` does not enable discovery) or MCUboot/custom trailer configuration. |
| `setup_script` | string \| mapping | none | always | Python setup hook executed before booting (or `{path, phases, on_recovery}`). |
| `setup_phases` | list<string> | none | with `setup_script` | Phases in which `setup_script` runs (`calibration`, `sweep`, `recovery`). |
| `setup_on_recovery` | bool | `false` | with `setup_script` | Whether `setup_script` also runs before recovery boots. |
| `setup_args` | mapping<string, any> | `{}` | with `setup_script` | JSON-compatible keyword arguments passed to `setup_script`. |
| `stimulus` | mapping | `{}` | always | Stimulus completion requirements for UART/bus-driven firmware. |
| `stimulus_frames` | list<mapping> | `[]` | always | Scripted input frames delivered to a peripheral during emulation. |
| `bundle_support_files` | list<path> | `[]` | always | Additional support files copied into exported reproducer bundles. |
| `emulation` | mapping | `{advance_immediately: true}` | always | Emulation clock settings (for example `advance_immediately`). |
| `machine_properties` (alias: `peripheral_properties`) | mapping<periph, mapping> | `{}` | always | Renode peripheral property overrides applied after loading the platform. |
| `flash_backend` | string | required on fault-backend platforms | always | Name of the fault-injection flash/NVM peripheral in the platform `.repl`. |
| `nvm_controller` | string | none | NVM controller faults | Name of the `GenericNvmController` peripheral in the platform `.repl`. |
| `otp_peripheral` | string | none | OTP fuse faults | Name of the `FaultableOTP` peripheral in the platform `.repl`. |
| `extra_peripherals` | list<path> | `[]` | always | Additional C# peripheral source files compiled into Renode. |
| `state_probe` | string \| mapping | none | always | Python probe script and contract used to inspect semantic firmware state. |
| `success_criteria` | mapping | required | always | Checks that determine whether a boot succeeded. |
| `success_criteria_overrides` | mapping<fault_type, mapping> | `{}` | always | Per-fault-type overrides for selected `success_criteria` keys. |
| `fault_sweep` | mapping | defaults | always | Fault types, evaluation mode, sweep strategy, timing, phase-2, and state-search settings. |
| `update_sequence` | list<mapping> | `[]` | always | Ordered multi-phase update scenario combining clean setup and faulted phases. |
| `state_fuzzer` | mapping | disabled | always | Synthetic persistent-metadata fuzzer configuration. |
| `security_policy` | mapping | none | always | Declared anti-rollback, minimum-version, and TOCTOU policy assertions. |
| `update_protocol` | mapping | none | always | Static update-protocol analyzer model (content, bindings, events, sequences). |
| `authorization_review` | mapping | none | always | Static authorization-review analyzer model (scalars, collections, digests, events, sequences). |
| `firmware_elf` | string (path) | none | always | Optional application firmware ELF used for symbol lookups and diagnostics. |
| `symbols_elf` | string (path) | none | always | Optional ELF providing symbols instead of or alongside `bootloader.elf`. |
| `fuzz_corpus` | string (path) | none | always | Optional fuzzing corpus path for crash-to-profile workflows. |
| `expect` | mapping | regression defaults | always | Expected audit verdict, control outcome, and per-point expectations. |
| `semantic_assertions` | mapping | `{}` | with `state_probe` | Expected semantic state values on control, faulted, always, or named phases. |
| `invariants` | list<string> | `[]` | always | Built-in or custom invariant names evaluated on every sweep result. |
| `invariant_providers` | string \| list<path> | `[]` | always | Custom Python modules supplying additional invariant functions. |
| `invariant_config` | mapping | `{}` | with `invariants` | Configuration sub-blocks for built-in and custom invariants. |
| `initial_states` | list<mapping> | `[]` | always | Multiple starting-state variants expanded into separate sweep runs. |
| `metadata_fault_regions` | list<mapping> | `[]` | always | Named flash/NVM metadata regions targeted by metadata faults or ownership checks. |
| `multi_component` | mapping | none | always | Multi-SoC / multi-component coordinated fault-injection configuration. |
| `nvs_region` | mapping | none | always | NVS storage region bounds and optional initial snapshot. |
| `bootloader_region` | mapping | none | always | Top-level bootloader flash region `{base, size}` for integrity and ownership checks. |
| `boot_register_pre_writes` | list<mapping> | `[]` | always | Register `{address, value}` writes applied before boot. |
| `boot_registers` | list<mapping> | `[]` | always | Named registers `{address, name}` sampled after boot. |
| `write_order_constraints` | list<mapping> | `[]` | always | Ordering constraints between persistent write address ranges. |
| `residual_image` | mapping | none | always | Pre-existing residual firmware image seeded into a slot before the sweep. |
| `scenario` | string | `runtime` | always | Profile scenario kind (`runtime` or `freshness_oracle`). |
| `skip_self_test` | bool | `false` | always | Exclude this profile from automated self-test runs. |
| `requires_build` | string | none | always | Optional build command or preparation instructions printed when declared runtime inputs are missing. |
| `strict_validation` | bool | `false` | always | Opt the profile into strict validation on every load. |
| `persistent_state_layout` | mapping | none | always | Security-state erase regions and field layout for write-order and cutpoint analysis. |
| `ownership_manifest_complete` | bool | `false` | always | Assert that declared slots, partitions, and regions completely map durable memory. |
| `terminal_error_paths` | list<mapping> | `[]` | always | Terminal error-handler escape specifications. |
| `boundary_campaigns` | list<mapping> | `[]` | execute + `update_sequence` | Parameterized boundary-value campaigns across integer widths and capacities. |
| `target_source` | string \| mapping | none | always | Declared upstream target provenance (`name`, `repository`, `revision`/`commit`, `license`). |
| `license` (alias: `license_spdx`) | string | none | always | Declared target SPDX license identifier evaluated by reproducer export. |
| `known_findings` | mapping \| list<mapping> | `[]` | always | Named finding matchers for classifying known issues in audit reports. |
| `driver_functions` | list<string> | `[]` | always | Flash/storage driver function names stripped from call-chain keys. |

### Emulation settings (`emulation`)

Renode emulation clock settings.

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `advance_immediately` | bool | `true` | execute mode | Enable Renode `emulation SetGlobalAdvanceImmediately` so idle wait-for-interrupt time advances without host-clock pacing. Set `false` for targets whose stimulus or peripherals depend on host pacing. |

### `bootloader`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `elf` | string (path) | required | always | Path to the bootloader ELF binary. |
| `entry` | int (address) | required | always | Reset or entry address of the bootloader. |
| `algorithm` | string | none | always | Optional bootloader algorithm tag (e.g. `swap-move`, `swap-scratch`, `overwrite-only`). |
| `driver_functions` | list<string> | `[]` | always | Driver function names stripped from call chains (merged with top-level `driver_functions`). |
| `license` (alias: `license_spdx`) | string | none | always | Declared bootloader SPDX license identifier evaluated by reproducer export. |

### `target_source`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `name` | string | none | always | Human-readable upstream target name. |
| `repository` | string | none | always | Upstream repository URL or identifier. |
| `revision` | string | required (or `commit`) | always | Immutable target source revision identifier. |
| `commit` | string (hex SHA) | required (or `revision`) | always | Full Git SHA-1/SHA-256 commit ID (canonicalized into `revision`). |
| `license` (alias: `license_spdx`) | string | none | always | Declared target-source SPDX license identifier evaluated by reproducer export. |
| `build_command` | string | none | always | Optional build command emitted into `fetch_and_build.sh` for non-redistributable reproducer exports. |

### `memory`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `sram` | mapping | required | always | SRAM address bounds (`start`, `end`). |
| `write_granularity` | int | `4` | always | Minimum flash/NVM write alignment in bytes (must be `>= 1`). |
| `page_size` | int | model unit, otherwise `4096` | always | Run erase sector/page fallback in bytes; an explicit value must agree with the storage model's unit. MRAM uses the declared value or 4096 independently of its program word. |
| `erase_fill` | int (0..255) | `0xFF` (backend default) | always | Byte value produced by an erase operation. |
| `slots` | mapping<name, mapping> | required | always | Named firmware image slots (`base`, `size`, optional `compiled_offset`). |
| `flash_timing` | string \| bool \| mapping | `off` | `mode: runtime`, `evaluation_mode: execute` | Datasheet flash program/erase timing model (`off`, `typical`, `maximum`, or `{program_us, erase_us}`). |
| `flash_wear` | string \| bool \| mapping | `off` | `scenario: runtime`, `evaluation_mode: execute` | Flash endurance tracking or wear-failure injection (`off` or `{mode, endurance_cycles, seed, cycles}`). |
| `word_wear` | string \| bool \| mapping | `off` | word-granular memory model, `evaluation_mode: execute` | Wear of one program unit by its count of completed programs (`off` or `{correctable_after, uncorrectable_after}`). A campaign control, not a datasheet behaviour. |
| `bootloader_region` | mapping | none | always | Bootloader flash region `{base, size}`. |
| `trace_address_map` | list<mapping> | `[]` | always | Offset-to-address translation intervals for write/erase traces. |
| `erase_regions` | list<mapping> | `[]` | always | Declared durable flash erase regions and sector sizes. |
| `postmortem_partitions` | list<mapping> | `[]` | always | Partitions captured and inspected during postmortem analysis. |
| `volatile_regions` | list<mapping> \| `auto` | `[]` | always | Volatile RAM/retention regions cleared across power loss. |
| `retained_regions` | list<mapping> | `[]` | always | Battery-backed RAM regions preserved across power loss when `vbat_present` is true. |
| `vbat_present` | bool | none | with `retained_regions` | Whether VBAT power preserves `retained_regions` across power cuts. |
| `persistent_ranges` | list<mapping> | `[]` | always | Named persistent byte ranges referenced by state search and ownership checks. |

### `memory.sram`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `start` | int (address) | required | always | Inclusive SRAM start address. |
| `end` | int (address) | required | always | Exclusive SRAM end address. |

### `memory.slots.<name>`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `base` | int (address) | required | always | Base address of the slot. |
| `size` | int (bytes) | required | always | Size of the slot in bytes. |
| `compiled_offset` | int (bytes) | none | always | Optional flash offset expected by compiled partition-map checks. |

### `memory.erase_regions[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `base` | int (address) | required | always | Base address of the erase region. |
| `size` | int (bytes) | required | always | Total byte length of the erase region. |
| `name` | string | none | always | Optional label for the region. |
| `sector_size` (alias: `erase_size`) | int (bytes) | none | always | Erase sector size within this region. |

### `memory.postmortem_partitions[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `base` | int (address) | required | always | Base address of the partition. |
| `size` | int (bytes) | required | always | Total byte length of the partition. |
| `name` | string | none | always | Label for the partition. |
| `sector_size` (alias: `erase_size`) | int (bytes) | none | always | Sector size of the partition. |
| `parent` | string | none | always | Optional containing owner name for nested ownership manifests. |

### `memory.volatile_regions[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `base` | int (address) | required | always | Base address of the volatile region. |
| `size` | int (bytes) | required | always | Size of the volatile region in bytes. |
| `name` | string | none | always | Optional label for the region. |
| `fill` | int (0..255) | `0` | always | Byte written across the region before a recovery or follow-up boot, in place of zero. |
| `fill_file` | string (path) | none | always | File whose bytes are written from the region base before a recovery or follow-up boot; at most the region size and 4096 bytes. Bytes past the file take `fill`. |

### `memory.retained_regions[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `base` | int (address) | required | always | Base address of the retained region. |
| `size` | int (bytes) | required | always | Size of the retained region in bytes. |
| `name` | string | none | always | Optional label for the region. |
| `fill` | int (0..255) | `0` | always | Byte fill value used when VBAT is absent. |

### `memory.persistent_ranges[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `name` | string | none | always | Optional name referenced by `state_search.address_ranges` or `metadata_fault_regions`. |
| `base` | int (address) | required (or `start`/`end`) | always | Start address when using `{base, size}` form. |
| `size` | int (bytes) | required with `base` | always | Length in bytes when using `{base, size}` form. |
| `start` | int (address) | required (or `base`/`size`) | always | Inclusive start address when using `{start, end}` form. |
| `end` | int (address) | required with `start` | always | Inclusive/exclusive end address when using `{start, end}` form. |

### `memory.bootloader_region` / `bootloader_region`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `base` | int (address) | required | always | Base address of the bootloader flash region. |
| `size` | int (bytes) | required | always | Size of the bootloader flash region in bytes. |

### `memory.trace_address_map[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `offset_start` | int | required | always | Inclusive trace-offset start of the mapped interval. |
| `offset_end` | int | required | always | Exclusive trace-offset end of the mapped interval. |
| `address_addend` | int | required | always | Signed addend translating trace offsets to CPU addresses. |

### `memory.flash_timing` (mapping form)

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `program_us` | int (> 0) | required in mapping form | `mode: runtime`, `evaluation_mode: execute` | Flash program latency in microseconds. |
| `erase_us` | int (> 0) | required in mapping form | `mode: runtime`, `evaluation_mode: execute` | Flash sector erase latency in microseconds. |

### `memory.flash_wear` (mapping form)

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `mode` | string | `count` | `scenario: runtime`, `evaluation_mode: execute` | Wear mode: `count` (track cycles) or `fail` (inject wear failures). |
| `endurance_cycles` | int | none | `mode: fail` | Erase endurance limit before wear failures occur. |
| `seed` | int (uint32) | `0` | always | PRNG seed for probabilistic wear failure. |
| `cycles` | int (>= 1) | `1` | always | Simulated prior erase cycles. |

### `pre_boot_state[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `address` | int (address) | required | always | Target bus address written before boot. |
| `u32` | int (uint32) | required | always | 32-bit little-endian word written to `address`. |

### `update_trigger`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `type` | string | required | always | Trigger generator type (e.g. `mcuboot_trailer`, `mcuboot_revert`, `none`). |
| `slot` | string | `staging` | always | Target slot name where the trigger trailer is written. |
| `max_align` | int | `8` | always | MCUboot flash alignment (`1`, `2`, `4`, `8`, `16`, or `32`). |
| `unprotected_tlv_sizes` | int (uint32) | none | MCUboot trailers | Unprotected TLV sizes word written ahead of `swap_info` in the trailer. |
| `image_ok` | int (0..255) | none | MCUboot trailers | Explicit `image_ok` trailer byte value (e.g. `0x01` confirmed, `0xFF` unconfirmed). |
| `copy_done` | int (0..255) | none | MCUboot trailers | Explicit `copy_done` trailer byte value. |
| `swap_info` | int (0..255) | none | MCUboot trailers | Explicit `swap_info` trailer byte value. |
| `swap_type` | int | none | MCUboot trailers | Explicit MCUboot swap type field. |
| `image_num` | int | `0` | MCUboot trailers | Image pair index for multi-image MCUboot layouts. |
| `swap_size` | int | none | MCUboot trailers | Explicit swap size recorded in the trailer. |
| `hdr_len` | int | none | MCUboot trailers | Image header length override. |
| `version` | string | none | MCUboot trailers | Optional trailer version tag. |

### `setup_script` (mapping form)

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `path` | string (path) | required | always | Path to the Python setup hook script; call `record_notice(text)` to include informational text in the audit report. |
| `phases` | list<string> | none | always | Phases where the setup script runs. |
| `on_recovery` | bool | `false` | always | Whether to re-run the setup script on recovery boots. |

### `state_probe`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `script` | string (path) | required | always | Path to the Python state-probe module exporting `collect_state()`. |
| `required_paths` | string \| list<string> | `[]` | always | Dotted state paths that must be present in probe output. |
| `contract_version` | int \| string | none | always | Optional expected probe contract version. |
| `format` | string | none | always | Optional probe output format identifier. |
| `config` | mapping | `{}` | always | Free-form configuration mapping passed to the probe script. |

### `success_criteria`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `vtor_in_slot` | string | none | always | Declared slot name (or `any`) that Cortex-M VTOR must point into. |
| `vector_table_offset` | int | `0` | with `vtor_in_slot` | Offset from slot base to the application vector table (e.g. MCUboot header size). |
| `pc_in_slot` | string | none | always | Declared slot name (or `any`) that PC must reside in after boot. |
| `marker_address` | int (address) | none | always | Address checked against `marker_value` after boot. |
| `marker_value` | int (uint32) | none | with `marker_address` | Expected 32-bit word at `marker_address`. |
| `image_hash` | bool | `false` | effective only in `evaluation_mode: execute` | Verify SHA-256 of the booted slot matches an allowed image. |
| `expected_image` | string | none | always | Declared image key in `images` expected on a clean/upgraded boot. |
| `allowed_images` | list<string> | `[]` | always | Declared image keys considered valid booted images. |
| `previous_image` | string | none | always | Declared image key representing a valid rollback to the prior image. |
| `image_hash_slot` | string | `exec` (or `any`) | with `image_hash` | Declared slot name to hash, or `any` to check all declared slots. |
| `image_hash_extent` | string \| int | `auto` | with `image_hash` | Byte extent hashed (`auto`, `slot`, `image`, or explicit byte count). |
| `otadata_expect` | string \| mapping | none | ESP32/OTA targets | Expected active OTA partition metadata after boot. |
| `otadata_expect_scope` | string | `always` | with `otadata_expect` | Scope where `otadata_expect` applies (`always`, `control`, `faulted`). |
| `bootloader_integrity` | bool | `false` | always | Verify bootloader flash bytes are unmodified after boot. |
| `config_checks` | list<mapping> | `[]` | always | Post-boot memory/register configuration assertions. |
| `boot_register_values` | mapping<name, int> | `{}` | with `boot_registers` and the `boot_registers_match` invariant, in `evaluation_mode: execute` | Expected values for named `boot_registers`, compared by the `boot_registers_match` invariant. |
| `max_reset_vector_offset` | int | none | always | Maximum allowed offset of the reset vector from slot base. |
| `memory_checks` | list<mapping> | `[]` | always | Post-boot word/halfword/byte memory comparison assertions. |
| `terminal_after_reset` | bool | `false` | `evaluation_mode: execute` | Require execution to reach a terminal state after reset. |
| `allow_fault_after_success` | bool | `false` | `evaluation_mode: execute` | Suppress deliberate post-success fault handlers (`IPSR` 2-6: NMI, HardFault, MemManage, BusFault, UsageFault; fault-vector entry; and active-handler `CFSR`/`HFSR`) when all success criteria held before the fault and still hold at run end. |
| `approved_image_running` | mapping | none | `evaluation_mode: execute` | Verify an approved image continues executing across a post-boot dwell window. |

### `success_criteria.approved_image_running`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `slot` | string | `exec` | `evaluation_mode: execute` | Slot name expected to hold the running image. |
| `images` | list<string> | from `allowed_images`/`expected_image` | `evaluation_mode: execute` | Declared image names approved to run. |
| `dwell_s` | float (> 0) | `0.25` | `evaluation_mode: execute` | Emulated dwell duration in seconds after reaching the image. |

### `success_criteria.memory_checks[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `address` | int (address) | required (or `symbol`) | always | Memory address to read. |
| `symbol` | string | required (or `address`) | always | ELF symbol name resolved to an address. |
| `expected_value` | int | required | always | Expected integer value. |
| `mask` | int | none | always | Optional bitmask applied before comparing. |
| `op` | string | `eq` | always | Comparison operator (`eq`, `ne`, `gt`, `ge`, `lt`, `le`). |
| `image` | string | none | always | Optional image name restricting when this check applies. |
| `width` | int (1\|2\|4) | `4` | always | Read width in bytes. |

### `success_criteria.config_checks[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `address` | int (address) | required (or `symbol`) | always | Address to read. |
| `symbol` | string | required (or `address`) | always | ELF symbol resolved to an address. |
| `expected` | int | none | always | Exact expected value. |
| `nonzero` | bool | `false` | always | Require the read value to be non-zero. |
| `range` | mapping `{min, max}` | none | always | Inclusive numeric bounds `{min, max}`. |
| `mask` | int | none | with `expected_masked` | Bitmask applied before checking `expected_masked`. |
| `expected_masked` | int | none | with `mask` | Expected value after `(value & mask)`. |
| `image` | string | none | always | Optional image name restricting when this check applies. |

### `success_criteria.config_checks[].range`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `min` | int | required | always | Inclusive minimum value. |
| `max` | int | required | always | Inclusive maximum value. |

### `success_criteria_overrides.<fault_type>`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `vtor_in_slot` | string | inherited | always | Override `vtor_in_slot` for this fault type. |
| `image_hash` | bool | inherited | always | Override `image_hash` for this fault type. |
| `image_hash_slot` | string | inherited | always | Override `image_hash_slot` for this fault type. |
| `memory_checks` | list<mapping> | inherited | always | Override `memory_checks` for this fault type. |
| `config_checks` | list<mapping> | inherited | always | Override `config_checks` for this fault type. |

### `fault_sweep`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `mode` | string | `runtime` | always | Sweep execution mode (only `runtime` is supported). |
| `max_writes` | int \| `auto` | `auto` | always | Maximum write points to plan (`0` for control-only, or `auto` from calibration). |
| `max_otp_blows` | int (> 0) | none | OTP platforms | Cap on planned OTP fuse-blow fault points. |
| `max_writes_cap` | int (> 0) | `100000` | always | Safety ceiling for enumerated write indices, including explicit `max_writes`. Execute-mode automatic calibration (including trigger discovery and cached calibration) refuses totals above the cap or evidence that the count was truncated by it; raise the cap and recalibrate, or use an explicit integer. A completed automatic calibration equal to the cap is accepted. Geometry-derived state-mode counts and explicit integer bounds can be capped. Single-profile audits then record `summary.runtime_sweep.writes_cap`, set `has_warnings: true`, and append the uncut requested range to the verdict. Component sweeps cap each component independently and retain its pre-cap count. Explicit trace-selected or multi-fault cuts can lie beyond this enumeration ceiling. |
| `max_step_limit` | int (> 0) | none | always | Maximum CPU instructions per boot before timeout. |
| `run_duration` | float \| string (> 0) | `"0.5"` | always | Emulated virtual-time budget per boot in seconds. |
| `calibration_time_slice` | float \| string (> 0) | none | always | Emulated polling interval during calibration in seconds. |
| `phase1_time_slice` | float \| string (> 0) | none | always | Emulated polling interval during Phase 1 fault runs in seconds. |
| `phase2_time_slice` | float \| string (> 0) | `calibration_time_slice` | always | Emulated polling interval during Phase 2 recovery runs in seconds. |
| `phase1_wall_timeout_s` | float (> 0) | none | always | Wall-clock timeout in seconds for Phase 1 runs. |
| `phase2_wall_timeout_s` | float (> 0) | `30.0` | always | Wall-clock timeout in seconds for Phase 2 recovery runs. |
| `runfor_watchdog_timeout_s` | float (> 0) | `300.0` | always | Host wall-clock watchdog timeout for a single Renode `RunFor` call. |
| `fault_types` | list<string> | `[power_loss]` | always | Fault types to plan and inject during the single-fault sweep. |
| `evaluation_mode` | string | platform-derived (`execute` or `state`) | always | Recovery evaluation mode: `execute` (re-boot target) or `state` (inspect vector/flash state). |
| `sweep_strategy` | string | `heuristic` | always | Point selection strategy: `heuristic`, `exhaustive`, or `distinct_states`. |
| `sweep_hash_bypass_symbols` | list<string> | `[]` | always | Optional verification symbols bypassed during calibration/sweep speedup. |
| `progress_stall_timeout_s` | float (>= 0) | none | always | Emulated-time progress-stall timeout after writes settle (`0` disables); set above the longest silent computation of a correct recovery (such as image verification). |
| `boot_cycles` | int (>= 1) | `1` | always | Number of consecutive post-fault boot cycles evaluated per point. |
| `boot_cycle_hook` | string \| mapping | none | `boot_cycles >= 2` | Hook executed between consecutive boot cycles (or `{path\|script, mutates_state, skip_on_terminal_fault}`). |
| `boot_cycle_hook_mutates_state` | bool | `true` | with `boot_cycle_hook` | Whether `boot_cycle_hook` may mutate persistent state. |
| `boot_cycle_hook_skip_on_terminal_fault` | bool | `false` | with `boot_cycle_hook` | Skip running `boot_cycle_hook` when a boot already ended in a terminal fault. |
| `firmware_reset_symbol` | string | none | always | ELF symbol indicating firmware-initiated reset. |
| `stimulus_tick_counter_symbol` | string | none | with `stimulus_frames` | ELF symbol of the firmware tick counter for `not_before_tick` delivery. |
| `stimulus_scheduler_state_symbol` | string | none | with `stimulus_frames` | ELF symbol of the firmware scheduler state for stimulus handoff. |
| `setup_once_per_machine` | bool | `false` | always | Run `setup_script` once per worker machine instead of per point. |
| `vtor_settle_iters` | int (>= 0) | `0` | always | Extra settle iterations after VTOR enters the target slot. |
| `tracking_start_address` | int (>= 0) | `0` | always | PC address at which write/erase tracking starts during Phase 1. |
| `tracking_start_symbol` | string | none | always | ELF symbol resolved to `tracking_start_address`. |
| `recovery_tracking_start_address` | int (>= 0) | none | `evaluation_mode: execute` | PC address at which tracking starts during Phase 2 recovery. |
| `recovery_tracking_start_symbol` | string | none | `evaluation_mode: execute` | ELF symbol resolved to `recovery_tracking_start_address`. |
| `calibration_stop` | mapping | none | `evaluation_mode: execute` | Early-stop address/symbol or success criteria for calibration. |
| `expected_rollback_at_cycle` | int (>= 2) | none | `boot_cycles >= 2` | Boot cycle on which an unconfirmed image is expected to roll back. |
| `phase2_fault` | mapping | disabled | always | Secondary/chained power-loss fault injection and recovery state search. |
| `hook_fault` | mapping | disabled | `boot_cycles >= 2` + `boot_cycle_hook` | Fault injection during `boot_cycle_hook` execution. |
| `confirm_cycle` | mapping | disabled | `evaluation_mode: execute`, fast or MRAM backend | Fault injection during post-boot image confirmation cycles. |
| `multi_fault` | mapping | disabled | always | Multi-stage combined fault sequences. |
| `read_fault_config` | mapping | none | `read_bit_flip` in fault types | Read-time bit-flip target regions, bit count, probability, and seed. |
| `instruction_skip_config` | mapping | none | `instruction_skip` in fault types | Instruction-skip target ranges/symbols, skip count, literal pools, and severity model. |
| `timed_bit_corruption_config` | mapping | none | `timed_bit_corruption` in fault types | PC-triggered flash bit-corruption pairs. |
| `verification_probes` | list<mapping> | `[]` | always | Return-value probes monitoring signature/hash verification functions. |
| `function_return_probes` | list<mapping> | `[]` | `mode: runtime`, `evaluation_mode: execute` | Function return-value telemetry probes for `success_implies_effect` contracts. |
| `verification_bypass_probe` | mapping | disabled | always | Multi-layer verification-bypass detection probe. |
| `metadata_fault` | mapping | disabled | always | Targeted faults restricted to `metadata_fault_regions`. |
| `metadata_delta` | mapping | disabled | single-cut `evaluation_mode: execute` | Post-fault metadata delta assertions on counter/version fields. |
| `partial_staging` | mapping | disabled | always | Truncated/partial staging-image campaign configuration. |
| `nvs_corruption` | mapping | disabled | `nvs_corruption` in fault types | NVS corruption modes, bit-flip counts, erase fractions, truncation offsets, and seed. |
| `fault_distribution` | mapping | `{mode: uniform}` | `bit_corruption` in fault types | Spatial distribution of bit-corruption faults (`uniform` or `clustered`). |
| `heuristic` | mapping | defaults | `sweep_strategy: heuristic` | Tiered heuristic point-selection parameters and critical regions. |
| `max_heuristic_points` | int (> 0) \| `null` | `2000` | `sweep_strategy: heuristic` | Target write-indexed heuristic point budget (`null` disables). With `heuristic.preserve_critical_tiers: true` (default), tiers 0/1 and first/last endpoints are never trimmed below this budget. |
| `max_distinct_states` | int (> 0) | none | `sweep_strategy: distinct_states` | Maximum distinct first-cut states selected by `distinct_states` strategy. |
| `quick_use_heuristic` | bool | `false` | always | Use heuristic selection when `--quick` is requested and an address-bearing trace is available (falls back to `--quick` three-point reduction otherwise). |
| `reset_mode` | string | `warm` | always | Reset mode between fault and recovery (`warm` or `cold`). Both run `machine Reset` and clear `volatile_regions` without recreating peripherals; `cold` also saves and restores NVM around the reset. |
| `i2c_fault_config` | mapping | none | I2C fault type in fault types | I2C proxy fault peripheral, address, fault types, transaction index, and seed. |
| `durability_model` | string | `direct` | `writeback` requires `evaluation_mode: execute` | Persistence model: `direct` (write-through) or `writeback` (buffered). |
| `writeback` | mapping | defaults | `durability_model: writeback` | Writeback buffer capacity, domains, explicit flush barriers, and erase-flush behavior. |
| `rc_injection_config` | mapping | defaults | `rc_injection` in fault types | Return-code fault injection symbols, return value/register, and severity model. |
| `mram_torn_word` | string \| list | `half` | MRAM/tracked backend | Torn-word mode or weighted mode list for `MRAMMemory` / `CustomMemoryFaultTracker`. |
| `mram_torn_word_seed` | int (uint32) | `0` | MRAM/tracked backend | PRNG seed for `mram_torn_word`. |
| `mram_torn_word_overrides` | mapping | `{}` | MRAM/tracked backend | Per-range or per-point torn-word mode overrides. |
| `mram_torn_word_adjacent` | bool | `false` | MRAM backend, `mram_torn_word` list of two or more modes | A program cut also leaves the unit programmed just before it, when that unit adjoins the interrupted one, in a second listed mode. |
| `torn_word` | string \| list | `fixed` | always | Torn-word fault mode (`fixed`, `half`, `partial_bits`, `uncorrectable`, or weighted list). |
| `torn_word_seed` | int (uint32) | `0` | always | PRNG seed for `torn_word`. |
| `torn_word_overrides` | mapping | `{}` | always | Per-range or per-point overrides for `torn_word`. |
| `include_erase_fault_points` | bool | `true` if erase fault types enabled, else `false` | always | Include erase fault points alongside write points in sweeps and phase-2 chains. |
| `require_planned_points_per_kind` | bool | `false` | always | Require every configured fault kind to produce at least one planned point. |
| `require_evaluated_points_per_kind` | bool | `false` | always | Require every configured fault kind to produce at least one evaluated point. |
| `require_judged_points_per_mode` | bool | `false` | always | Require every configured torn-word mode to produce judged points. |
| `allow_followup_timeout` | bool | `false` | always | Allow follow-up boot cycles to time out without failing the point. |
| `points` | list<string \| int> | `[]` | always | Explicit single-fault point IDs or write indices to test. |
| `trace_replay_cross_check_every` | int (>= 0) | `100` | always | Interval for live cross-checking trace-replayed points (`0` disables). |
| `report_uncorrectable_marks` | bool | `false` | always | List every uncorrectable-word mark that survives a boot, including marks the cut did not make, with the named regions holding each (`signals.uncorrectable_marks`). |
| `trace_replay_cross_check` | bool \| mapping | derived from `trace_replay_cross_check_every` | always | Structured cross-check schedule (`false` or `{first, last, every_sampled, every}`). |
| `driver_functions` | list<string> | `[]` | always | Driver function names stripped from call chains (merged with top-level `driver_functions`). |
| `recovery_coverage` | mapping | disabled | `evaluation_mode: execute` | Recovery code-coverage tracking configuration. |
| `marginal_operations` | mapping | disabled | `evaluation_mode: execute` | Marginal flash program/erase retention-corruption campaign settings. |
| `fault_handler_early_stop` | bool \| string \| mapping | `off` | always | Stop recovery early at provable self-branching fault handlers (`true`/`self_branch`), any fault handler entry (`any`), or explicit targets (`{mode, symbols, addresses}`). |
| `skip_followup_on_terminal_fault` | bool | `false` | always | Skip follow-up cycles after cycle 0 hits lockup, erased-vector lockup, unmapped fetch, fault-handler early stop, or a provable self-branch with zero writes and erases. |
| `cut_rotation` | mapping `{count, index}` | none | always | Run `index` of a `count`-run rotation over the planned program and erase cuts and the listed torn-word modes. |
| `stimulus_early_stop` | bool \| string \| mapping | `off` | with `stimulus_frames` | Stop booting once stimulus exchanges complete (`off`, `immediate`, or `{mode, settle_s}`). |
| `stimulus` | mapping | `{}` | always | Sweep-scoped stimulus completion requirements. |
| `workers` | int \| `auto` \| mapping | none (CLI default) | always | Parallel worker count (`int`, `auto`, or sizing mapping). |
| `max_workers` | int (> 0) | none | always | Upper cap on automatically sized workers. |
| `worker_memory_headroom` | float (0..1) | none | always | Fraction of available memory reserved as headroom when sizing workers. |
| `worker_memory_growth_factor` | float (> 0) | `1.0` (runner default) | always | Multiplier applied to measured worker RSS when sizing workers. |

### `fault_sweep.boot_cycle_hook` (mapping form)

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `path` (alias: `script`) | string (path) | required (or `script`) | `boot_cycles >= 2` | Path to the Python boot-cycle hook script. |
| `mutates_state` | bool | `true` | always | Whether the hook mutates persistent memory. |
| `skip_on_terminal_fault` | bool | `false` | always | Skip running the hook if the prior boot ended in a terminal fault. |

### `fault_sweep.phase2_fault`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `false` | always | Enable secondary power-loss faults during recovery. |
| `first_fault_types` | list<string> | derived from `fault_sweep.fault_types` | always | First-cut fault types (`power_loss`, `interrupted_erase`). |
| `fault_types` | list<string> | `[power_loss]` | always | Follow-up fault types injected during recovery. |
| `max_points` | int (>= 0) | `0` (default cap) | always | Cap each measured recovery operation range before sampling; zero uses the smaller of 50 and the first-stage write bound (at least one). Explicit pairs and chains ignore this cap. |
| `pairs` | list | `[]` | always | Explicit `[p1, p2]` pairs or typed cut-pair mappings (also accepts runner keys `fault_points_csv`/`FAULT_POINTS_CSV`, `fault_type_csv`/`FAULT_TYPE_CSV`). |
| `chains` | list | `[]` | `evaluation_mode: execute` | Explicit multi-cut chains of length `2..8` (`[operation_index, fault_type]`). |
| `state_search` | mapping | disabled | `mode: runtime`, `evaluation_mode: execute`, `durability_model: direct` | Stateful multi-cut recovery explorer settings. |

### `fault_sweep.phase2_fault.state_search`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `false` | `evaluation_mode: execute` | Enable stateful multi-cut recovery exploration. |
| `plan_only` | bool | `false` | always | Stop after planning first cuts and printing shard/plan summaries. |
| `replay_only` | bool | `false` | with `corpus` | Replay corpus chains only without exploring new states. |
| `first_cuts` | mapping | `{mode: quick}` (or `distinct_states` with `sweep_strategy: distinct_states`) | always | First-cut selection mapping (`{mode, ranges, keys}`). Defaults to `quick` (first, middle, and last operation per selected domain) when omitted, unless `fault_sweep.sweep_strategy: distinct_states` is set. |
| `max_cuts` | int (>= 2) | `2` | always | Maximum chain depth (number of cuts). |
| `max_new_states` | int (>= 1) | `1000` | always | Maximum newly discovered persistent states before stopping. |
| `max_wall_time_s` | float (> 0) | `900.0` | always | Wall-clock budget in seconds for the state search. |
| `address_ranges` | list<mapping> \| `persistent_ranges` | derived from `memory.persistent_ranges` | always | Address ranges restricting which recovery operations become candidate later cuts (operations outside these ranges still update the computed persistent state and full region hashes used for state identity). |
| `cross_check_every` | int (>= 0) | `100` | always | Live cross-check interval for generation-2+ state-search transitions (`0` disables; when `> 0`, checks the first generation-2+ state and every Nth boot by global search boot ordinal, including first cuts). |
| `determinism_preflight` | int (>= 0) | `0` (`1` with `read_set_reuse` or `recovery_coverage`) | always | Number of determinism preflight re-runs before exploration. |
| `shard_count` | int (>= 1) | `1` | always | Total number of static search shards. |
| `shard_index` | int (`0..shard_count-1`) | `0` | always | Zero-based index of this search shard. |
| `shard_partition` | string | `state_identity` | always | Shard partitioning key (`state_identity` or `call_context`). |
| `order` | string | `breadth_first` | always | Frontier scheduling order (`breadth_first` or `best_first`). |
| `max_boots_without_new_coverage` (alias: `plateau_boots`) | int (> 0) | none | `recovery_coverage` enabled | Stop search after this many boots without new recovery coverage. |
| `recovery_coverage` | mapping | inherited from `fault_sweep.recovery_coverage` | always | State-search-scoped recovery coverage configuration. |
| `corpus` | string (path) \| mapping | none | always | Persistent chain corpus input path or mapping (output, replay limits, and regression gates). |
| `read_set_reuse` | bool \| mapping | disabled | always | Reuse cached boot results when a state's read bytes are unchanged. |
| `snapshot_start` | bool \| mapping | disabled | always | Snapshot the VM at a pre-persistent-read PC to speed up recovery boots. |
| `workers` | int \| `auto` \| mapping | `1` | always | Worker count for parallel state search. |
| `max_workers` | int (> 0) | none | always | Upper cap on state-search workers. |
| `worker_memory_headroom` | float (0..1) | none | always | Memory headroom fraction reserved when sizing state-search workers. |
| `worker_memory_growth_factor` | float (> 0) | `1.0` (runner default) | always | RSS growth factor used when sizing state-search workers. |
| `strip_driver_functions` | bool | `true` | always | Strip configured `driver_functions` frames from chain call keys. |
| `chain_keys` | bool \| string | enabled | always | Control stable call-chain key recording during search. |

### `fault_sweep.phase2_fault.state_search.first_cuts`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `mode` | string | `quick` | always | Selection mode (`quick`, `all`, `distinct_states`, `ranges`, `keys`). Defaults to `quick` when omitted (or `distinct_states` when `sweep_strategy: distinct_states`). |
| `ranges` | list<mapping> | `[]` | `mode: ranges` | Index or address ranges restricting first cuts. |
| `keys` | list<mapping> | `[]` | `mode: keys` | Stable chain keys selecting specific first cuts. |

### `state_search.address_ranges[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `start` | int (address) | required with `end` | always | Inclusive range start address. |
| `end` | int (address) | required with `start` | always | Inclusive range end address. |
| `base` | int (address) | required with `size` | always | Range base address. |
| `size` | int (bytes) | required with `base` | always | Range length in bytes. |
| `range` (alias: `persistent_range`) | string | required (or address bounds) | always | Name of an entry in `memory.persistent_ranges`. |

### `state_search.read_set_reuse`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `true` when mapping present | always | Enable read-set memoization of recovery boots. |
| `verify_every` | int (>= 1) | `10` | always | Re-execute the first cache hit and every Nth cache hit live to verify soundness (`0` is refused). |
| `max_entries` | int (> 0) | `4096` | always | Maximum cached read-set entries retained in memory. |

### `state_search.snapshot_start`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `true` when mapping present | always | Enable VM snapshot restore before the first persistent read. |
| `address` | int (address) | auto-detected | always | Explicit PC address at which to capture the snapshot. |
| `verify_every` | int (>= 1) | `10` | always | Run the first snapshot boot and every Nth boot cold to verify snapshot equivalence (`0` is refused). |
| `followup_cycles` | bool | `true` | always | Allow snapshot restore on follow-up boot cycles. |

### `state_search.corpus`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `path` | string (path) | none | always | Path to an input/output YAML chain corpus file. |
| `output_path` | string (path) | `path` | always | Separate output path for writing updated corpus entries. |
| `replay_max_entries` | int (>= 0) | `100` | always | Maximum corpus entries replayed in one audit (`0` disables live replay; ignored under `replay_only`). |
| `replay_max_wall_time_s` | float (> 0) | none | always | Wall-clock budget in seconds for corpus replay. |
| `retain_not_found_runs` | int (>= 0) | `3` | always | Consecutive misses before an unprotected corpus entry is retired. |
| `max_entries` | int (> 0) | `1000` | always | Cap on total active entries stored in the corpus. |
| `error_on_regression` | bool | `false` | always | Fail if a previously passing corpus entry now fails. |
| `error_on_different_failure` | bool | `false` | always | Fail if a corpus entry fails with a different signature. |
| `error_on_not_found` | bool | `false` | always | Fail if a corpus entry's chain cannot be resolved. |
| `error_on_deferred` | bool | `false` (`true` under `replay_only`) | always | Fail if replay budget defers active corpus entries. |
| `error_on_approximate` | bool | `false` | always | Fail if a keyed cut resolves only approximately. |
| `accept_group_size_change` | bool | `false` | always | Allow `error_on_approximate` to accept replays whose only resolution difference is `group_size` so refreshed `group_size_hint` values can publish. |
| `seed_chains` | list<string> | `[]` | always | Fixed point-ID chains imported into a new or existing corpus on startup. |
| `replay_shard` | int (>= 0) \| `all` | `0` | always | Shard index (or `all`) that performs live corpus replay. |

### `fault_sweep.hook_fault`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `false` | `boot_cycles >= 2` + `boot_cycle_hook` | Enable fault injection during boot-cycle hooks. |
| `fault_types` | list<string> | `[power_loss]` | always | Fault types injected during hook execution. |
| `max_points` | int (>= 0) | `0` (default cap) | always | Cap the measured hook write range before sampling; zero uses the smaller of 50 and the first-stage write bound (at least one). |

### `fault_sweep.confirm_cycle`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `false` | always | Enable fault injection during image confirmation. |
| `confirm_function` | string | required when enabled | always | ELF symbol or hex address of the confirmation function. |
| `post_confirm_assertions` | list<mapping> | `[]` | always | Memory assertions verified after confirmation completes. |
| `expected_ratchet_version` | int | none | always | Expected anti-rollback ratchet counter after confirmation. |
| `fault_types` | list<string> | `[power_loss]` | always | Fault types injected during the confirm cycle. |
| `max_points` | int (>= 0) | `0` (default cap) | always | Cap the measured confirmation write range before sampling; zero uses the smaller of 50 and the first-stage write bound (at least one). |

### `fault_sweep.confirm_cycle.post_confirm_assertions[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `address` | int (address) | required | always | Address read after confirmation. |
| `expected` | int (uint32) \| list<int> | required | always | Expected 32-bit value, or a non-empty list of accepted 32-bit values. |
| `label` | string | none | always | Human-readable assertion label. |

### `fault_sweep.multi_fault`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `false` | always | Enable multi-stage combined fault sequences. |
| `max_faults_per_run` | int (>= 2) | `2` | always | Number of fault stages per sequence. |
| `strategy` | string | `pairwise_interesting` | always | Sequence planning strategy (`pairwise_interesting`, `boundary_pairs`, `random_pairs`, `explicit`). |
| `fallback_strategy` | string | `boundary_pairs` | always | Fallback strategy when `pairwise_interesting` finds no seed points. |
| `max_pairs` | int (>= 1) | `5000` | always | Maximum multi-fault sequences to plan. |
| `seed` | int (uint32) | none | always | PRNG seed for `random_pairs`. |
| `sequences` | list<list> | `[]` | always | Explicit multi-fault index sequences. |

### `fault_sweep.read_fault_config`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `target_regions` | list<mapping> | `[]` | `read_bit_flip` in fault types | Address ranges `{start, end}` eligible for read bit-flips. |
| `bit_flip_count` | int (>= 1) | `1` | `read_bit_flip` in fault types | Number of bits flipped per read fault. |
| `fault_probability` | float (`0.0..1.0`) | `1.0` | `read_bit_flip` in fault types | Probability of corrupting each matching read. |
| `seed` | int (uint32) | `0` | `read_bit_flip` in fault types | PRNG seed for read bit-flip selection. |

### `fault_sweep.read_fault_config.target_regions[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `start` | int (address) | required | always | Inclusive start address. |
| `end` | int (address) | required | always | Exclusive end address (`> start`). |

### `fault_sweep.instruction_skip_config`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `skip_count` | int (>= 1) | `1` | `instruction_skip` in fault types | Number of consecutive instructions skipped at each target PC. |
| `target_addresses` | list<mapping> | `[]` | `instruction_skip` in fault types | Code regions `{start, end}` or `{symbol}` targeted for instruction skips. |
| `include_literal_pools` | bool | `false` | `instruction_skip` in fault types | Include literal-pool halfwords when enumerating Thumb instruction addresses. |
| `severity_model` | string | `security` | `instruction_skip` in fault types | Severity classification model for skip findings. |

### `instruction_skip_config.target_addresses[]` / `heuristic.critical_regions[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `start` | int (address) | required (or `symbol`) | always | Inclusive start address. |
| `end` | int (address) | required with `start` | always | Exclusive end address. |
| `symbol` | string | required (or `start`/`end`) | always | ELF function symbol resolved to `[start, end)`. |

### `fault_sweep.timed_bit_corruption_config`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `pairs` | list<mapping> | `[]` | `timed_bit_corruption` in fault types | Trigger-PC and target-address bit-corruption pairs. |

### `fault_sweep.timed_bit_corruption_config.pairs[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `trigger` | mapping `{address}` | required | always | PC address that triggers the corruption. |
| `corrupt_address` | int (address) | required | always | Flash/NVM address corrupted when the trigger PC hits. |
| `bit_flips` | int (>= 1) | `1` | always | Number of bits flipped at `corrupt_address`. |

### `timed_bit_corruption_config.pairs[].trigger`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `address` | int (address) | required | always | Explicit PC address triggering corruption. |

### `fault_sweep.calibration_stop`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `address` | int (address) | none | `evaluation_mode: execute` | Stop calibration once PC reaches this address. |
| `symbol` | string | none | `evaluation_mode: execute` | ELF symbol resolved to `address`. |
| `success_criteria` | bool | `false` | `evaluation_mode: execute` | Stop calibration as soon as `success_criteria` are satisfied. |

### `fault_sweep.verification_probes[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `symbol` | string | required | always | Verification function symbol to instrument. |
| `return_register` | string \| int | `r0` | always | Register carrying the function return code. |
| `success_value` | int | `0` | always | Return value indicating verification succeeded. |
| `label` | string | `symbol` | always | Report label for this probe. |

### `fault_sweep.function_return_probes[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `symbol` | string | required | `mode: runtime`, `evaluation_mode: execute` | Function symbol to record return values for. |
| `return_register` | string \| int | `r0` | always | Register carrying the return value. |
| `label` | string | `symbol` | always | Probe label referenced by `success_implies_effect` contracts. |
| `capture` | string | `all` | always | Capture policy (`all`, `first`, `last`). |

### `fault_sweep.verification_bypass_probe`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `false` | always | Enable multi-layer verification-bypass detection. |
| `probe_functions` | list<mapping> | `[]` | always | Verification functions monitored across defense layers. |

### `verification_bypass_probe.probe_functions[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `symbol` | string | required | always | Function symbol to monitor. |
| `return_register` | string \| int | `r0` | always | Return-value register. |
| `expected_success_value` | int | `0` | always | Expected return value on successful verification. |
| `layer` | string | none | always | Defense-in-depth layer name. |

### `fault_sweep.metadata_fault`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `false` | with `metadata_fault_regions` | Enable targeted faults on `metadata_fault_regions`. |
| `fault_types` | list<string> | `[bit_corruption]` | always | Fault types injected into metadata regions. |

### `fault_sweep.metadata_delta`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `false` | always | Enable metadata field delta checks between control and faulted runs. |
| `fields` | list<mapping> | `[]` | always | Metadata fields with allowed `[min_delta, max_delta]` bounds. |

### `fault_sweep.metadata_delta.fields[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `address` | int (address) | required | always | Address of the 32-bit metadata field. |
| `name` | string | required | always | Field name shown in findings. |
| `min_delta` | int | none | always | Minimum permitted delta from baseline. |
| `max_delta` | int | none | always | Maximum permitted delta from baseline. |
| `when` | string | `always` | always | Condition under which the delta constraint applies. |

### `fault_sweep.partial_staging`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `true` when mapping present | always | Enable partial/truncated staging image tests. |
| `staging_slot` | string | `staging` | always | Slot name holding the staged image. |
| `staging_image` | string (path) | from `images[staging_slot]` | always | Optional override path to the staging binary. |
| `fill_pattern` | int (0..255) | `0xFF` | always | Byte value filling the unprogrammed tail. |
| `header_size` | int (>= 0) | `0` | always | Image header size in bytes used for structural truncation points. |
| `trailer_size` | int (>= 0) | `0` | always | Trailer size in bytes reserved at the end of the slot. |
| `truncation_points` | int \| list<int> | auto | always | Count of automatic truncation points or explicit byte offsets. |
| `offsets` | list<int> | `[]` | always | Explicit byte truncation offsets. |
| `max_points` | int (> 0) | default cap | always | Maximum truncation points generated. |
| `sector_size` | int (> 0) | `memory.page_size` | always | Sector size for sector-boundary truncation points. |

### `fault_sweep.nvs_corruption`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `false` | `nvs_corruption` in fault types | Enable structured NVS corruption points. |
| `modes` | list<string> | defaults | `nvs_corruption` in fault types | Corruption modes (`bit_flip`, `partial_erase`, `truncate`, etc.). |
| `bit_flip_counts` | list<int> | `[1]` | `nvs_corruption` in fault types | Bit-flip counts tested per NVS corruption point. |
| `erase_fractions` | list<float> | defaults | `nvs_corruption` in fault types | Fractional sector-erase proportions tested. |
| `truncate_offsets` | list<int> | `[]` | `nvs_corruption` in fault types | Explicit NVS truncation offsets in bytes. |
| `seed` | int (uint32) | `0` | `nvs_corruption` in fault types | PRNG seed for NVS corruption. |

### `fault_sweep.fault_distribution`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `mode` | string | `uniform` | `bit_corruption` in fault types | Spatial distribution mode (`uniform` or `clustered`). |
| `cluster_sectors` | list<int> | `[]` | `mode: clustered` | Sector indices forming the high-probability fault cluster. |
| `cluster_start` | int (address) | none | `mode: clustered` | Cluster start address. |
| `cluster_end` | int (address) | none | `mode: clustered` | Cluster end address. |
| `flip_probability_in_cluster` | float (`0.0..1.0`) | `0.1` | `mode: clustered` | Bit-flip probability inside the cluster. |
| `flip_probability_outside` | float (`0.0..1.0`) | `0.001` | `mode: clustered` | Bit-flip probability outside the cluster. |
| `seed` | int (uint32) | `0` | `bit_corruption` in fault types | PRNG seed for clustered distribution. |

### `fault_sweep.cut_rotation`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `count` | int (>= 1) | required | always | Number of runs in the rotation; at least the number of listed torn-word modes. |
| `index` | int (0..count-1) | required | always | Which run of the rotation this is. `--rotation-index` overrides it. |

### `fault_sweep.heuristic`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `tier2_step` | int (>= 1) | `4` | `sweep_strategy: heuristic` | Sampling stride for tier-2 structural writes. |
| `tier3_step` | int (>= 1) | `16` | `sweep_strategy: heuristic` | Sampling stride for tier-3 bulk writes. |
| `discontinuity_window` | int (>= 0) | `2` | `sweep_strategy: heuristic` | Extra writes sampled on either side of address discontinuities. |
| `target_points` | int (>= 1) | none | `sweep_strategy: heuristic` | Optional target total heuristic point budget; trims tiers 2–3 only unless `preserve_critical_tiers: false`. |
| `preserve_critical_tiers` | bool | `true` | `sweep_strategy: heuristic` | Keep all tier-0/tier-1 critical writes and first/last endpoints even when they exceed `target_points` / `max_heuristic_points` (set `false` for a strict cap). |
| `shard_count` | int (>= 1) | `1` | `sweep_strategy: heuristic` | Number of deterministic shards partitioning tier-3 bulk writes (tier-0/1/2 and endpoints are shared by every shard). |
| `shard_index` | int (`0..shard_count-1`) | `0` | `sweep_strategy: heuristic` | Zero-based shard index for this run. |
| `random_tail_budget` | int (>= 0) | `0` | `sweep_strategy: heuristic` | Additional pseudo-random tail points sampled from unselected writes. |
| `critical_regions` | list<mapping> | `[]` | `sweep_strategy: heuristic` | Address ranges `{start, end}` or `{symbol}` promoted to tier-0 exhaustive coverage. |

### `fault_sweep.i2c_fault_config`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `peripheral_name` | string | required | I2C fault type in fault types | Full Renode name of the `I2CFaultProxy` peripheral (e.g. `sysbus.i2c_proxy`). |
| `target_address` | int (0..127) | `0` | I2C fault type in fault types | 7-bit I2C device address targeted for fault injection. |
| `fault_types` | list<string> | from `fault_sweep.fault_types` | I2C fault type in fault types | When supplied, must be nonempty and match the I2C fault types in `fault_sweep.fault_types` (`i2c_nack`, `i2c_timeout`, `i2c_bit_flip`, `i2c_truncated`, `i2c_wrong_address`). |
| `fault_at_transaction` | int (>= 0) | `0` | I2C fault type in fault types | Zero-based I2C transaction index to fault. |
| `fault_seed` | int (uint32) | `0` | I2C fault type in fault types | PRNG seed for byte corruption. |

### `fault_sweep.writeback`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `buffer_capacity` | int (> 0) \| `auto` | `auto` | `durability_model: writeback` | Maximum buffered uncommitted writes (`auto` derives from `page_size / write_granularity`). |
| `domains` | list<mapping> | `[]` | `durability_model: writeback` | Optional address-domain partitions with separate buffers. |
| `barriers` | list<mapping> | `[]` | `durability_model: writeback` | Explicit write addresses or ELF symbols that flush buffered writes. |
| `erase_flushes_domain` | bool | `false` | `durability_model: writeback` | Whether an erase flushes buffered writes before erasing. |

### `fault_sweep.writeback.barriers[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `address` | int (address) | required (or `symbol`) | `durability_model: writeback` | Explicit bus address whose write acts as a flush barrier. |
| `symbol` | string | required (or `address`) | `durability_model: writeback` | ELF symbol resolved to a flush-barrier address at profile load. |
| `type` | string | none | `durability_model: writeback` | Optional barrier descriptor label. |

### `fault_sweep.rc_injection_config`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `symbols` | list<string> | `[flash_area_write]` | `rc_injection` in fault types | Function symbols whose return value is replaced with `return_value`. |
| `return_value` | int | `-5` | `rc_injection` in fault types | Injected error return code. |
| `return_register` | int \| string | `0` (`r0`) | `rc_injection` in fault types | CPU register receiving `return_value`. |
| `require_applied` | bool | `true` | `rc_injection` in fault types | Require the fault hook to actually fire during the run. |
| `severity_model` | string | `security` | `rc_injection` in fault types | Severity classification model for return-code injection findings. |

### `fault_sweep.recovery_coverage` / `state_search.recovery_coverage`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `false` omitted, `true` present | `evaluation_mode: execute` | Enable recovery basic-block/function coverage tracking. |
| `functions` | list<string> | `[]` | always | Function names or patterns included in coverage scoring. |
| `source_files` | list<string> | `[]` | always | Source file filters for DWARF-based coverage scoping. |
| `address_ranges` | list<mapping> | `[]` | always | Explicit code address ranges `{start, end}` scored for coverage. |
| `mechanism` | string | `auto` | always | Coverage instrumentation mechanism (`auto`, `block_hook`, `pc_trace`). |
| `function_match` | string | `substring` | always | Function-name matching mode (`substring`, `exact`, `prefix`, `glob`). |

### `fault_sweep.marginal_operations`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `true` when mapping present | `evaluation_mode: execute` | Enable marginal flash operation corruption campaign. |
| `window_us` | float (> 0) | `75.0` | always | Vulnerability window width in microseconds. |
| `bit_fraction` | float (`0..1`) | `0.125` | always | Fraction of written/erased bits disturbed. |
| `decay` | bool \| string | none | always | Optional time-decay model for disturbed bits. |
| `seed` | int (uint32) | `0` | always | PRNG seed for bit disturbance selection. |
| `direction` | string | `auto` | always | Bit drift direction (`auto`, `to_erased`, `to_programmed`, `both`). |

### `fault_sweep.trace_replay_cross_check` (mapping form)

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `first` | bool | none | always | Include (`true`) or exclude (`false`) the first planned cut of each kind; setting this switches to position mode. |
| `last` | bool | none | always | Include (`true`) or exclude (`false`) the last planned cut of each kind; setting this switches to position mode. |
| `every_sampled` | int (>= 0) | none | always | Live cross-check every Nth planned cut by position within each kind; setting this switches to position mode. |
| `every` | int (>= 0) | none (`trace_replay_cross_check_every`, default `100`, in interval mode) | always | Live cross-check planned cuts whose zero-based fault index is divisible by `every`. In position mode, the interval rule applies only when `every` is also explicitly set in this mapping. |

### `fault_sweep.fault_handler_early_stop` (mapping form)

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `mode` | string | `off` | always | Early-stop mode (`off`, `self_branch`, `any`). |
| `symbols` | list<string> | `[]` | always | Fault-handler symbol names that trigger early stop. |
| `addresses` | list<int> | `[]` | always | Fault-handler PC addresses that trigger early stop. |

### `fault_sweep.stimulus_early_stop` (mapping form)

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `mode` | string | `off` | with `stimulus_frames` | Early-stop mode (`off`, `slice`, or `immediate`). |
| `settle_s` | float (>= 0) | `0.0` | with `stimulus_frames` | Additional emulated settle time in seconds after stimulus completion. |
| `response_timeout_s` | float (> 0) | slice-bounded default | with `stimulus_frames` | Emulated-time deadline for unanswered stimulus replies. |

### `fault_sweep.workers` / `state_search.workers` (mapping form)

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `mode` | string | `auto` | always | Automatic worker sizing mode (`auto`). |
| `max_workers` (alias: `max`) | int (> 0) | none | always | Upper cap on automatically sized workers. |
| `memory_headroom` (alias: `headroom`) | float (0..1) | none | always | Usable fraction of available memory budget. |
| `memory_growth_factor` (alias: `growth_factor`) | float (> 0) | `1.0` | always | Multiplier applied to calibrated worker RSS. |

### `nvs_region`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `address` | int (address) | required | always | Base address of the NVS region. |
| `size` | int (bytes) | required | always | Byte size of the NVS region. |
| `snapshot` | string (path) | none | always | Optional binary file pre-loaded into the NVS region. |
| `parent` | string | none | always | Optional containing owner name for nested ownership manifests. |

### `expect` / `initial_states[].expect`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `mode` | string | `regression` | always | Expectation mode: `regression` (strict expected findings) or `exploratory` (zero findings still passes). |
| `should_find_issues` | bool | `false` | always | Whether the audit is expected to find issues. |
| `control_outcome` | string | `success` | always | Expected outcome of the clean control boot, and the outcome every faulted point is compared against: a faulted point whose effective outcome differs from it is a `boot_outcome` issue, including `success` when `control_outcome` is `wrong_image`. |
| `allow_semantic_only_issues` | bool | `false` | always | Self-test only (`scripts/self_test.py`): allow semantic-only findings (0 bricks) to satisfy `should_find_issues: true`; `tardigrade audit` verdicts ignore this key. |
| `allow_control_only_issues` | bool | `false` | always | Allow control-only findings without faulted-point findings; when `control_outcome` is `success`, still requires a control finding (such as non-zero `control.issue_count`, failed control checks, finding codes, or passing `semantic_assertions.control`). |
| `allow_followup_timeout` | bool | `false` | always | Allow follow-up boot cycles to time out. |
| `required_issue_reasons` | list<string> | `[]` | always | Exact `issue_reasons` keys that must appear in findings when `should_find_issues: true` (enforced by both `tardigrade audit` and `scripts/self_test.py`). |
| `ignored_issue_fault_types` | list<string> | `[]` | always | Fault types whose issue points are excluded from verdict gating in both `tardigrade audit` and `scripts/self_test.py`. |
| `findings_per_mode` | bool \| list<string> | `false` | with weighted `torn_word` modes | Require findings across configured torn-word modes. |
| `points` | mapping<point_id, mapping> | `{}` | always | Per-point expected outcome/class assertions. |

### `security_policy`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `anti_rollback` | bool | `false` | always | Require anti-rollback protection. |
| `minimum_version` | string \| int | none | always | Minimum permitted firmware version. |
| `toctou_protection` | bool | `false` | always | Require time-of-check-to-time-of-use protection. |

### `state_fuzzer`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `enabled` | bool | `false` | always | Enable synthetic metadata state fuzzing. |
| `metadata_model` | mapping | none | when enabled | Base address, fill byte, and structured field descriptors. |
| `iterations` | int (>= 1) | `100` | always | Number of mutated metadata states tested. |
| `seed` | int (uint32) | `0` | always | PRNG seed for metadata fuzzing. |

### `state_fuzzer.metadata_model`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `base_address` | int (address) | required | always | Base address of the metadata buffer. |
| `fields` | list<mapping> | required | always | Field definitions inside the metadata buffer. |
| `fill` | int (0..255) | `0xFF` | always | Default fill byte for unspecified bytes. |

### `state_fuzzer.metadata_model.fields[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `name` | string | required | always | Field identifier. |
| `offset` | int (>= 0) | required | always | Byte offset from `base_address`. |
| `size` | int (> 0) | required | always | Field width in bytes. |
| `type` | string | none | always | Field semantic type (e.g. `magic`, `counter`, `flags`, `crc`). |
| `valid` | list<int> | none | always | Discrete valid values for this field. |
| `valid_range` | list<int> | none | always | Two-element `[min, max]` valid value range. |

### `residual_image`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `slot` | string | required | always | Declared slot pre-populated with a prior image. |
| `prior_image` | string (path) | none | always | Binary image pre-written into `slot`. |
| `fill_pattern` | int (0..255) | none | always | Byte pattern pre-filled into `slot`. |

### `metadata_fault_regions[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `name` | string | required | always | Unique label for the metadata region. |
| `start` | int (address) | absolute form | always | Inclusive start address (pair with `end`). |
| `end` | int (address) | absolute form | always | Exclusive end address (pair with `start`). |
| `base` | int (address) | base/size form | always | Base address (pair with `size`). |
| `range` | string | range-ref form | always | Name of an entry in `memory.persistent_ranges`. |
| `slot` | string | slot-relative form | always | Declared slot name (pair with `offset`/`size` or `end_offset`). |
| `offset` | int | slot-relative form | always | Byte offset from slot base. |
| `size` | int (> 0) | base/size or relative form | always | Region size in bytes. |
| `end_offset` | int | slot-relative form | always | Exclusive end offset from slot base. |
| `parent` | string | none | always | Optional containing owner name for nested ownership manifests. |

### `boot_register_pre_writes[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `address` | int (address) | required | always | Register address written before boot. |
| `value` | int (uint32) | required | always | 32-bit value written to the register. |

### `boot_registers[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `address` | int (address) | required | always | Register address sampled after boot. |
| `name` | string | required | always | Register name referenced by `success_criteria.boot_register_values`. |

### `write_order_constraints[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `first` | mapping `{start, size}` | required | always | Region that must be written first. |
| `then` | mapping `{start, size}` | required | always | Region that must be written after `first`. |
| `label` | string | none | always | Human-readable constraint label. |
| `bidirectional` | bool | `false` | always | Allow either strict ordering without interleaving. |

### `write_order_constraints[].first` / `.then`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `start` | int (address) | required | always | Start address of the constrained region. |
| `size` | int (> 0) | required | always | Byte size of the constrained region. |

### `initial_states[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `name` | string | required | always | Unique identifier for the initial-state variant. |
| `description` | string | `""` | always | Optional description of the starting state. |
| `pre_boot_state` | list<mapping> | inherited | always | Pre-boot memory writes for this variant. |
| `setup_script` | string (path) | inherited | always | Setup script override for this variant. |
| `update_trigger` | string \| mapping | inherited | always | Update trigger override for this variant. |
| `expect` | mapping | inherited | always | Per-variant expectation overrides. |

### `update_sequence[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `name` | string | required | always | Unique name for this update phase. |
| `description` | string | `""` | always | Optional phase description. |
| `images` | mapping<slot, path> | `{}` | always | Images staged into slots at the start of this phase. |
| `setup_script` | string \| mapping | none | always | Phase-specific setup script. |
| `setup_phases` | list<string> | none | always | Phases in which `setup_script` runs. |
| `setup_on_recovery` | bool | `false` | always | Whether `setup_script` runs on recovery boots in this phase. |
| `setup_args` | mapping<string, any> | `{}` | always | Phase-specific keyword arguments merged onto top-level `setup_args`. |
| `stimulus_frames` | list<mapping> | `[]` | always | Phase-specific peripheral input frames. |
| `pre_boot_state` | list<mapping> | `[]` | always | Pre-boot memory writes applied before this phase. |
| `success_criteria` | mapping | inherited | always | Phase-specific success criteria (`expected_image` required on clean phases before later phases). |
| `boot_cycles` | int (>= 1) | inherited | always | Boot cycle count override for this phase. |
| `boot_cycle_hook` | string \| mapping | inherited | always | Boot-cycle hook override for this phase. |
| `boot_cycle_hook_mutates_state` | bool | inherited | always | Override `boot_cycle_hook_mutates_state` for this phase. |
| `boot_cycle_hook_skip_on_terminal_fault` | bool | inherited | always | Override `boot_cycle_hook_skip_on_terminal_fault` for this phase. |
| `expected_rollback_at_cycle` | int (>= 2) | inherited | always | Override `expected_rollback_at_cycle` for this phase. |
| `fault_injection` | bool | `true` | always | Set `false` for clean setup phases that precede a faulted phase. |
| `fault_types` | list<string> | inherited | always | Phase-specific fault types. |

### `boundary_campaigns[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `name` | string | required | `evaluation_mode: execute` + `update_sequence` | Campaign identifier. |
| `parameter` | string | required | always | Parameter name varied across boundary candidates. |
| `type` | string | required | always | Parameter kind (`uint`, `int`, `capacity`, etc.). |
| `width_bits` | int | required for integer types | always | Bit width of the integer parameter (e.g. `16`, `32`, `64`). |
| `capacity` | mapping `{storage_bytes, element_bytes}` | required for capacity type | always | Storage and element byte sizes deriving capacity boundary values. |
| `values` | list<string \| int> | required | always | Candidate boundary selectors (e.g. `zero`, `one`, `max_minus_one`, `max`, `wrap`). |
| `setup_environment` | mapping<string, string> | `{}` | always | Environment variables passed to setup hooks. |
| `follow_up` | mapping `{parameter_value, expect}` | none | always | Follow-up phase candidate relation (e.g. `next`, `previous`, `same`) and expected outcome. |

### `boundary_campaigns[].follow_up`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `parameter_value` | string \| int | required | always | Follow-up value selector (`next`, `previous`, `same`, or explicit integer). |
| `expect` | string | required | always | Expected follow-up result (`accept`, `reject`, etc.). |

### `terminal_error_paths[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `name` | string | required | always | Terminal error path name. |
| `handler_symbols` | list<string> | `[]` | always | Symbols representing terminal error handlers. |
| `containing_symbols` | list<string> | `[]` | always | Calling/containing function symbols scoped to this path. |
| `forbidden_sink_symbols` | list<string> | `[]` | always | Symbols that must never be reached after entering the error path. |
| `expected_control` | string | none | always | Expected control behavior (`halt`, `reset`, `reject`). |
| `required_failure_marker` | mapping | none | always | Memory marker `{address, expected_value, mask, op}` required on failure. |
| `observation_window` | int \| float | none | always | Window over which escape to forbidden sinks is observed. |

### `terminal_error_paths[].required_failure_marker`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `address` | int (address) | required | always | Marker address. |
| `expected_value` | int | required | always | Expected marker value. |
| `mask` | int | none | always | Optional bitmask. |
| `op` | string | `eq` | always | Comparison operator (`eq`, `ne`, etc.). |

### `multi_component`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `components` | list<mapping> | required | always | List of component sub-profiles in the multi-component system. |
| `fault_matrix` | string | `independent` | always | Fault pairing matrix across components (`independent` or `cross_product`). |

### `multi_component.components[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `name` | string | required | always | Unique component identifier. |
| `platform` | string (path) | required | always | Path to this component's `.repl` platform file. |
| `bootloader` | mapping | required | always | Component bootloader ELF and entry point. |
| `memory` | mapping | required | always | Component SRAM and slot map. |
| `images` | mapping<slot, path> | `{}` | always | Component firmware binaries. |
| `pre_boot_state` | list<mapping> | `[]` | always | Component pre-boot memory writes. |
| `setup_script` | string (path) | none | always | Component setup hook. |
| `extra_peripherals` | list<path> | `[]` | always | Component extra C# peripherals. |
| `success_criteria` | mapping | required | always | Component success criteria. |
| `fault_sweep` | mapping | inherited | always | Optional component-specific fault sweep overrides. |
| `flash_backend` | string | inherited from parent `flash_backend` | required on fault-backend platforms | Component fault-injection peripheral name; overrides the parent's `flash_backend` when the component uses a different platform. |

### `invariant_config`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `semantic_state_stage` | string | `final` | with `state_probe` | Semantic state invariants evaluate: `final` (the state after recovery) or `fault_snapshot` (the state probed at the fault, before recovery). |
| `stimulus_completion` | mapping | `{}` | with `stimulus_completion` invariant | Stimulus completion gate configuration. |
| `success_implies_effect` | list<mapping> | required when `success_implies_effect` listed | always | Contracts linking function return values to persistent effects. |
| `state_relations` | list<mapping> | required when `state_relations` listed | always | Relational predicates across semantic state paths. |
| `transaction_state_isolation` | mapping | required when `transaction_state_isolation` listed | always | Phases and state paths that must stay isolated across transactions. |
| `reference_state_atomicity` | mapping | required when `reference_state_atomicity` listed | always | Allowed clean/baseline/tolerated state sets for atomic updates. |
| `persistent_state_fail_closed` | mapping | required when `persistent_state_fail_closed` listed | always | Fail-closed semantic state assertions on rejected updates. |
| `atomic_state_groups` | list<mapping> | required when `atomic_state_groups` listed | always | Groups of state paths that must transition atomically together. |
| `monotonic_state_fields` | list \| mapping | required when `monotonic_state_fields` listed | always | Monotonic counter/version state paths and direction (`nondecreasing` / `nonincreasing`). |
| `zephyr_fcb_durability` | mapping | none | with `zephyr_fcb_durability` invariant | Configuration for Zephyr FCB durability invariant. |

### `invariant_config.atomic_state_groups[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `name` | string | optional label | always | Group identifier. |
| `members` | list<mapping> | required (>= 2 members) | always | Member state paths with `{path, before, after}` values. |

### `invariant_config.atomic_state_groups[].members[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `path` | string | required | always | Dotted semantic state path. |
| `before` | any | required | always | Pre-update value. |
| `after` | any | required | always | Post-update value. |

### `invariant_config.monotonic_state_fields`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `paths` (alias: `fields`) | list<string \| mapping> | required | always | State paths (or `{path, direction}` entries) checked for monotonicity. |
| `direction` | string | `nondecreasing` | always | Default direction (`nondecreasing` or `nonincreasing`). |

### `invariant_config.monotonic_state_fields.paths[]` (mapping form)

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `path` | string | required | always | Dotted semantic state path. |
| `direction` | string | inherited | always | Per-path direction (`nondecreasing` or `nonincreasing`). |

### `invariant_config.transaction_state_isolation`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `reset_phases` (alias: `clear_phases`) | list<string> | required | always | Phase names that reset or clear transaction state. |
| `paths` (alias: `fields`) | list<string> | required | always | Semantic state paths checked for isolation. |

### `stimulus` / `fault_sweep.stimulus` / `invariant_config.stimulus_completion`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `require_completion` | bool | `false` | `stimulus` / `fault_sweep.stimulus` only | Require scripted stimulus exchanges to complete before boot finishes. |
| `require_on_control` | bool | `true` when completion required | always | Enforce stimulus completion on control boots. |
| `require_on_clean_phases` | bool | `true` when completion required | always | Enforce stimulus completion on clean `update_sequence` phases. |
| `require_on_faulted` | bool | `true` | always | Enforce stimulus completion on faulted runs. |
| `require_stimulus_present` | bool \| mapping | `false` | always | Require stimulus metadata to be present on evaluated runs. |
| `require_exchanges` | list<string> | `[]` | always | Specific exchange labels that must complete. |
| `scopes` | list<string> | none | always | Boot scopes to evaluate (`control`, `clean_phases`, `faulted`). |
| `only_on_success_boots` | bool | `false` | always | Evaluate completion only on boots whose outcome is `success`. |
| `ignore_boot_outcomes` | list<string> | `[]` | always | Boot outcomes exempt from stimulus completion failures. |

### `stimulus_frames[]`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `peripheral` | string | required | always | Target Renode peripheral name (e.g. `sysbus.usart1`). |
| `boot_index` | int (>= 0) | `0` | always | Zero-based boot index on which frames are injected. |
| `frames` | list<string \| mapping> | required | always | Ordered frame payloads delivered to `peripheral`. |
| `idle_symbol` | string | none | always | ELF idle-loop symbol triggering frame delivery. |
| `quiet_gap` | int (>= 1) | `1` | always | Idle iterations waited between consecutive frames. |
| `not_before_tick` | int (>= 0) | none | with `stimulus_tick_counter_symbol` | Minimum firmware tick value before delivering frames. |
| `handoff` | mapping | none | with `stimulus_scheduler_state_symbol` | Scheduler handoff trigger configuration. |
| `delivery` | string | `idle` | always | What releases each frame once the frame before it is handled: `idle` (idle hook, idle line and `quiet_gap`), `back_to_back` (as soon as the previous frame is sent), or `during_operation` (a memory operation is observed). |
| `operation_symbol` | string | none | with `delivery: during_operation` | ELF symbol whose execution marks a memory operation in progress. Without it the idle hook polls the memory backend's busy state. |
| `after_operations` | int (>= 0) | `0` | with `operation_symbol` | Hits of `operation_symbol` to let pass before the frame is sent. |

### `known_findings`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `name` | string | mapping key or required | always | Known-finding class identifier. |
| `finding_codes` (aliases: `exactly_finding_codes`, `exact_finding_codes`, `finding_codes_exact`, `none_finding_codes`, `excluded_finding_codes`, `finding_codes_none`) | list<string> \| mapping | `[]` | always | Legacy any-overlap finding codes (combined with legacy `failed_checks` and `failed_memory_checks` as one OR test; use `exactly_*` / `none_*` or `{exact, none}` to require each dimension independently), with aliases `exactly_finding_codes` / `exact_finding_codes` / `finding_codes_exact` and `none_finding_codes` / `excluded_finding_codes` / `finding_codes_none`. |
| `fault_class` (alias: `fault_classes`) | string \| list<string> | `[]` | always | Matching fault class(es). |
| `failed_checks` (aliases: `exactly_failed_checks`, `exact_failed_checks`, `failed_checks_exact`, `failed_checks_exactly`, `none_failed_checks`, `excluded_failed_checks`, `failed_checks_none`) | list<string> | `[]` | always | Legacy any-overlap non-memory failed check labels (excludes `kind: memory_check`; forms one OR test together with legacy `finding_codes` and `failed_memory_checks`), with `exactly_*` and `none_*` variants for independent AND matching. |
| `failed_memory_checks` (aliases: `exactly_failed_memory_checks`, `exact_failed_memory_checks`, `failed_memory_checks_exact`, `failed_memory_checks_exactly`, `none_failed_memory_checks`, `excluded_failed_memory_checks`, `failed_memory_checks_none`) | list<string> | `[]` | always | Legacy any-overlap failed `memory_checks` labels (forms one OR test together with legacy `finding_codes` and `failed_checks`), with `exactly_*` and `none_*` variants for independent AND matching. |
| `cut_index_ranges` (aliases: `cut_index_range`, `cut_ranges`, `cut_indices`) | list<mapping> | `[]` | always | Cut-index ranges matching single-fault cuts. |
| `cut_chain` (aliases: `cut_chain_matcher`, `chain_matcher`, `chain_cuts`, `chain_length`, `cut_chain_length`, `stable_chain_ids`, `chain_ids`, `stable_chain_keys`, `corpus_entry_ids`) | mapping | none | always | Chain matcher (`length`, `positions` with `indices`/`position`/`cut_ranges`, `stable_chain_ids`). |
| `paths_after_cut` (aliases: `paths_after_repeat`, `paths`, `unchanged_paths`, `lost_paths`, `changed_paths`) | mapping | none | always | Semantic state path changes (`unchanged`, `lost`, `changed`) after the first cut. |
| `written_path_values` (aliases: `written_values`, `stage_written_values`) | mapping | none | always | Expected written values by stage (`after_cut`, `after_repeat`). |
| `boot_outcomes` (aliases: `cycle_boot_outcomes`, `cycle_outcomes`) | list<string> \| mapping | none | always | Matching per-cycle boot outcomes. |

### `semantic_assertions`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `control` | mapping<path, any> | `{}` | with `state_probe` | Assertions evaluated on clean control boots. |
| `faulted` | mapping<path, any> | `{}` | with `state_probe` | Assertions evaluated on faulted boots. |
| `always` | mapping<path, any> | `{}` | with `state_probe` | Assertions evaluated on every boot. |
| `phases` | mapping<phase, mapping> | `{}` | with `update_sequence` | Per-phase semantic state assertions. |
| `allowed_keys_under` (alias: `forbidden_prefix_except`) | mapping<prefix, list<string>> | `{}` | with `state_probe` | Whitelist of allowed sub-keys under a dotted state prefix. |

### `authorization_review`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `scalars` | mapping<name, mapping> | `{}` | always | Named scalar fields reviewed/authorized (`path`, `type`, `review`, `authorization`, `width_bits`, `encoding`, `max_encoded_bytes`, `max_bytes`, `max_chars`, `enum_values`). |
| `collections` | mapping<name, mapping> | `{}` | always | Named collection fields (`path`, `max_items`, `review`, `authorization`, `normalization`, `item_scalars`). |
| `digests` | mapping<name, mapping> | `{}` | always | Named SHA-256 digests (`algorithm`, `covers`). |
| `events` | mapping<name, mapping> | required | always | Protocol events (`kind`, `produces`, `reviews`, `requires`, `digest`). |
| `sequences` | list<mapping> | required | always | Ordered event sequences (`name`, `events`) analyzed for review/authorization gaps. |

### `authorization_review.scalars.<name>` / `.item_scalars.<name>`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `path` | string | scalar name | top-level scalars only | Dotted logical path of the field. |
| `type` | string | required | always | Scalar type (`uint`, `int`, `bool`, `string`, `bytes`, `enum`). |
| `review` | string | `required` | always | Review requirement (`required`). |
| `authorization` | string | none | top-level scalars only | Set `required` if authorization must bind this scalar. |
| `width_bits` | int | `128` | `type: uint\|int` | Integer bit width (`8`, `16`, `32`, `64`, `128`). |
| `encoding` | string | required for `uint`/`int` | `type: uint\|int` | Wire encoding (`big_endian_fixed`, `little_endian_fixed`, `varint`). |
| `max_encoded_bytes` | int (> 0) | `32` | `encoding: varint` | Maximum encoded varint byte length. |
| `max_bytes` | int (> 0) | default cap | `type: bytes` | Maximum byte-string length. |
| `max_chars` | int (> 0) | default cap | `type: string` | Maximum character length. |
| `enum_values` | list<string> | required for `enum` | `type: enum` | Allowed non-empty enum string values. |

### `authorization_review.collections.<name>`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `path` | string | required | always | Dotted logical path of the collection. |
| `max_items` | int (> 0) | default cap | always | Maximum allowed collection items. |
| `review` | string | `required` | always | Review requirement (`required`). |
| `authorization` | string | none | always | Set `required` if authorization must bind the collection. |
| `normalization` | string | none | always | Optional normalization mode (`ordered`). |
| `item_scalars` | mapping<name, mapping> | required | always | Scalar schema for each item in the collection. |

### `authorization_review.digests.<name>`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `algorithm` | string | required (`sha256`) | always | Digest algorithm. |
| `covers` | list<string> | required | always | Scalar and collection names covered by the digest. |

### `authorization_review.events.<name>`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `kind` | string | required | always | Event kind (`parse`, `user_review`, `digest`, `signature`, `authorization`). |
| `produces` | list<string> | `[]` | `kind: parse` | Fields produced by parsing. |
| `reviews` | list<string> | `[]` | `kind: user_review` | Fields reviewed by the user. |
| `requires` | list<string> | `[]` | `kind: authorization` | Fields required for authorization. |
| `digest` | string | none | `kind: digest\|signature` | Digest name computed or signed by this event. |

### `update_protocol`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `metadata` | mapping | `{}` | always | Protocol metadata attributes. |
| `content` | mapping<name, mapping> | `{}` | always | Named update content items (`semantic`, `size`). |
| `destinations` | mapping<name, mapping> | `{}` | always | Named target storage destinations (`role`, `require_modeled_content`). |
| `content_bindings` | list<mapping> | `[]` | always | Parent-to-child authenticity bindings (`authenticated_parent`, `child`, `method`). |
| `events` | mapping<name, mapping> | `{}` | always | Named protocol step definitions. |
| `bindings` | list<mapping> | `[]` | always | Field authentication bindings (`fields`, `before`, `required`). |
| `sequences` | list<mapping> | `[]` | always | Ordered event sequences (`name`, `events`) checked against policy. |
| `required_policies` | list<string> | `[]` | always | Security policies enforced on `sequences`. |

### `persistent_state_layout`

| Key | Type | Default | Condition | Description |
| --- | --- | --- | --- | --- |
| `erase_regions` | list<mapping> | `[]` | always | Erase regions (`base`, `size`, `sector_size`/`erase_size`, `name`). |
| `fields` | list<mapping> | `[]` | always | Persistent security-state fields (`name`, `address`/`base`, `size`, `role`, `parent`). |

<!-- END GENERATED PROFILE KEY REFERENCE -->

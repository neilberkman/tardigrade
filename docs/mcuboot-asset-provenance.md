# MCUboot Asset Provenance and Swap-Table Verification

All 32 tracked `results/oss_validation/assets/oss_mcuboot_*.elf` bootloader binaries carry a `.symtab` symbol table, have an adjacent `<stem>_commit.txt` file recording their 40-character upstream MCUboot commit SHA, and match the upstream `boot_swap_tables` bytes from `boot/bootutil/src/bootutil_public.c` for their commit and swap algorithm. For the earlier PR #2214 swap-offset investigation and the diagnosis of the unrecorded `boot_swap_tables` modification in repository commit `4295e59`, see [docs/mcuboot-pr2214-swap-offset.md](mcuboot-pr2214-swap-offset.md).

## Swap-table generations

Upstream MCUboot `boot/bootutil/src/bootutil_public.c` defines `boot_swap_tables` in three byte layouts across the commits represented in `results/oss_validation/assets/`:

| Generation | Size | Hex bytes | Commits and build condition |
| --- | --- | --- | --- |
| `gen1` | 18 B | `040104030402040104010403010303040104` | Pre-PR #2100 commits `fb2cf0ec3da3`, `172694eac08d`, `c50b332ba794`, and `2ac797677ef0`, plus detached-worktree builds `429e2fea2451` and `90fd59d2f9e4` where `west build` links `libmcuboot_util.a` from the Zephyr v3.7.0 workspace module at `fb2cf0ec3da3687b93f28e556ab682bdd4b85223` |
| `gen2` | 18 B | `040104030402040104010403010403040104` | Post-PR #2100 move and scratch builds at `4f3935638e3e`, `664093d07023`, `25e2761c6690`, `33094fc5a500`, `66d41e73a267`, `d00b11dc234c`, `7253f01c06e1`, `f76fba706a66`, `cf36068c2005`, `e7114f7b6251`, and `f84b9d3fd019` where entry 2 sets `magic_secondary_slot` to `BOOT_MAGIC_ANY` |
| `gen3` | 28 B | `04010403040104040104030404020401040104040301040304010404` | Swap-offset builds at `725d63c9d5bc`, `e7114f7b6251`, `b893d34f564f`, and `f84b9d3fd019` compiled with `MCUBOOT_SWAP_USING_OFFSET=1`, adding `copy_done_secondary_slot` to each 7-byte struct and prepending the 4th secondary `copy_done` revert entry |

## Tracked MCUboot ELF inventory

Every tracked `oss_mcuboot_*.elf` has an adjacent `oss_mcuboot_*_commit.txt` file established from `scripts/bootstrap_mcuboot_matrix_assets.sh`, `results/oss_validation/assets/mcuboot_head_commit.txt`, `docs/mcuboot-differentials.md`, `docs/mcuboot-writeback-triage.md`, and the embedded `.rodata` boot banner. Note that `oss_mcuboot_mcuboot_swap_current_guard.elf` compiles a 1-line `swap_move.c` guard fault study on top of upstream commit `664093d07023bb3051f00f3ad5585b3220ad2354` as documented in `docs/mcuboot-writeback-triage.md`, while its `boot_swap_tables` bytes in `bootutil_public.c` remain unmodified upstream `gen2`.

| ELF | MCUboot commit | Algorithm | Platform | `.symtab` present | `boot_swap_tables` address | Swap table verified |
| --- | --- | --- | --- | --- | --- | --- |
| `oss_mcuboot_head.elf` | `664093d07023bb3051f00f3ad5585b3220ad2354` | `move` | `nrf52840dk/nrf52840` | yes | `0x00005fb4` | yes, `gen2` |
| `oss_mcuboot_head_move_nrf52.elf` | `f84b9d3fd019fb1945e532924bee7a9c03c77373` | `move` | `nrf52840dk/nrf52840` | yes | `0x000060bb` | yes, `gen2` |
| `oss_mcuboot_head_move_nrf52_seccounter.elf` | `fb2cf0ec3da3687b93f28e556ab682bdd4b85223` | `move` | `nrf52840dk/nrf52840` | yes | `0x0000601f` | yes, `gen1` |
| `oss_mcuboot_head_move_small.elf` | `f84b9d3fd019fb1945e532924bee7a9c03c77373` | `move` | `nrf52840dk/nrf52840` | yes | `0x000060bb` | yes, `gen2` |
| `oss_mcuboot_head_move_stm32f4.elf` | `f84b9d3fd019fb1945e532924bee7a9c03c77373` | `move` | `nucleo_f429zi` | yes | `0x080060ec` | yes, `gen2` |
| `oss_mcuboot_head_offset.elf` | `b893d34f564f454f454f3643b05b1e18fb457e5c` | `offset` | `nrf52840dk/nrf52840` | yes | `0x0000633a` | yes, `gen3` |
| `oss_mcuboot_head_offset_nrf52.elf` | `f84b9d3fd019fb1945e532924bee7a9c03c77373` | `offset` | `nrf52840dk/nrf52840` | yes | `0x0000633a` | yes, `gen3` |
| `oss_mcuboot_head_offset_small.elf` | `f84b9d3fd019fb1945e532924bee7a9c03c77373` | `offset` | `nrf52840dk/nrf52840` | yes | `0x0000633a` | yes, `gen3` |
| `oss_mcuboot_head_offset_stm32f4.elf` | `f84b9d3fd019fb1945e532924bee7a9c03c77373` | `offset` | `nucleo_f429zi` | yes | `0x08006363` | yes, `gen3` |
| `oss_mcuboot_head_scratch_nrf52.elf` | `f84b9d3fd019fb1945e532924bee7a9c03c77373` | `scratch` | `nrf52840dk/nrf52840` | yes | `0x0000631d` | yes, `gen2` |
| `oss_mcuboot_head_scratch_small.elf` | `f84b9d3fd019fb1945e532924bee7a9c03c77373` | `scratch` | `nrf52840dk/nrf52840` | yes | `0x0000631d` | yes, `gen2` |
| `oss_mcuboot_head_scratch_stm32f4.elf` | `f84b9d3fd019fb1945e532924bee7a9c03c77373` | `scratch` | `nucleo_f429zi` | yes | `0x0800633b` | yes, `gen2` |
| `oss_mcuboot_mcuboot_swap_current_guard.elf` | `664093d07023bb3051f00f3ad5585b3220ad2354` | `move` | `nrf52840dk/nrf52840` | yes | `0x00006cc8` | yes, `gen2` |
| `oss_mcuboot_pr2100_broken.elf` | `2ac797677ef04aa416a07294ad8ced87e90e8e9f` | `move` | `nrf52840dk/nrf52840` | yes | `0x0000605e` | yes, `gen1` |
| `oss_mcuboot_pr2100_fixed.elf` | `4f3935638e3e4535246ff1372796f7a22880c4d9` | `move` | `nrf52840dk/nrf52840` | yes | `0x0000605e` | yes, `gen2` |
| `oss_mcuboot_pr2109_scratch_broken.elf` | `172694eac08dd041576d0f56bafa6a594d02ba87` | `scratch` | `nrf52840dk/nrf52840` | yes | `0x00005fdb` | yes, `gen1` |
| `oss_mcuboot_pr2109_scratch_fixed.elf` | `c50b332ba794bd35c1915fdf5342fb5ce10e7ab6` | `scratch` | `nrf52840dk/nrf52840` | yes | `0x00005fdb` | yes, `gen1` |
| `oss_mcuboot_pr2199_move_broken.elf` | `25e2761c669035c991dff115f03e34f1505bd97a` | `move` | `nrf52840dk/nrf52840` | yes | `0x00005fee` | yes, `gen2` |
| `oss_mcuboot_pr2199_move_fixed.elf` | `33094fc5a50096c8cbb3d2f443c4162a0ff08ea8` | `move` | `nrf52840dk/nrf52840` | yes | `0x0000607d` | yes, `gen2` |
| `oss_mcuboot_pr2206_scratch_geom_broken.elf` | `66d41e73a2676beca20e26a957dbc07a9b907879` | `scratch` | `nucleo_f429zi` | yes | `0x08006051` | yes, `gen2` |
| `oss_mcuboot_pr2206_scratch_geom_fixed.elf` | `d00b11dc234caee267eb12376e2279ed57c35d5d` | `scratch` | `nucleo_f429zi` | yes | `0x0800611d` | yes, `gen2` |
| `oss_mcuboot_pr2214_offset_geom_broken.elf` | `429e2fea24518f178cd4d33928cb66fcb0205803` | `offset` | `nucleo_f429zi` | yes | `0x0800622d` | yes, `gen1` |
| `oss_mcuboot_pr2214_offset_geom_fixed.elf` | `90fd59d2f9e45c24d0833dd391dcdc932b3b1908` | `offset` | `nucleo_f429zi` | yes | `0x0800622d` | yes, `gen1` |
| `oss_mcuboot_pr2214_offset_nrf52_broken.elf` | `429e2fea24518f178cd4d33928cb66fcb0205803` | `offset` | `nrf52840dk/nrf52840` | yes | `0x00006290` | yes, `gen1` |
| `oss_mcuboot_pr2214_offset_nrf52_fixed.elf` | `90fd59d2f9e45c24d0833dd391dcdc932b3b1908` | `offset` | `nrf52840dk/nrf52840` | yes | `0x00006290` | yes, `gen1` |
| `oss_mcuboot_pr3011_move_broken.elf` | `cf36068c20053e9802df72096e3f1600ab9af5a0` | `move` | `nrf52840dk/nrf52840` | yes | `0x00006565` | yes, `gen2` |
| `oss_mcuboot_pr3011_move_fixed.elf` | `e7114f7b6251830b3d39a1d6fae53b3cc9fa74b3` | `move` | `nrf52840dk/nrf52840` | yes | `0x00006565` | yes, `gen2` |
| `oss_mcuboot_pr3011_offset_broken.elf` | `725d63c9d5bc1bb572d802e7a768daf504186daf` | `offset` | `nrf52840dk/nrf52840` | yes | `0x00007d18` | yes, `gen3` |
| `oss_mcuboot_pr3011_offset_fixed.elf` | `e7114f7b6251830b3d39a1d6fae53b3cc9fa74b3` | `offset` | `nrf52840dk/nrf52840` | yes | `0x00007d04` | yes, `gen3` |
| `oss_mcuboot_scratch_broken.elf` | `7253f01c06e19d2c5d7b146fedcf4473200b6b0d` | `scratch` | `nrf52840dk/nrf52840` | yes | `0x00006231` | yes, `gen2` |
| `oss_mcuboot_scratch_fixed.elf` | `f76fba706a66ce08d733468b47f89e26d59b3de5` | `scratch` | `nrf52840dk/nrf52840` | yes | `0x00006231` | yes, `gen2` |
| `oss_mcuboot_stm32f4.elf` | `fb2cf0ec3da3687b93f28e556ab682bdd4b85223` | `move` | `nucleo_f429zi` | yes | `0x08005d8a` | yes, `gen1` |

The PR #3011 pair was built with `scripts/build_mcuboot_head_matrix.sh` at
Zephyr commit `36940db938a8f4a1e919496793ed439850a221c2`, using GNU Arm Embedded
13.2.1 and the tracked nRF52840 move configuration. The only MCUboot source
difference is the requested commit (`cf36068c2005` or `e7114f7b6251`). Both
ELFs have `CONFIG_ASSERT` unset (`CONFIG_ASSERT_VERBOSE=y` remains present),
so Zephyr assertions are compiled out.

The issue #3010 swap-offset pair uses the same Zephyr commit and GNU Arm
13.2.1 toolchain. The broken ELF is MCUboot v2.5.0 commit `725d63c9d5bc`;
the fixed ELF is PR #3011 commit `e7114f7b6251`. Both use the tracked offset
configuration with `CONFIG_ASSERT=y`, `CONFIG_ASSERT_LEVEL=2`, and
`CONFIG_ASSERT_VERBOSE=y`. Their `assert_post_action` symbols are at
`0x0000573e` and `0x0000547c`, respectively.

## Rebuilt ELFs restoring `.symtab`

In commit `4295e59`, `oss_mcuboot_head_offset.elf`, `oss_mcuboot_pr2199_move_broken.elf`, and `oss_mcuboot_pr2199_move_fixed.elf` were stripped without `-g`, removing `.symtab` and `.strtab`. Running `MCUBOOT_BOOTSTRAP_SCOPE=swaptable bash scripts/bootstrap_mcuboot_matrix_assets.sh` rebuilds all three ELFs against Zephyr `36940db938a8f4a1e919496793ed439850a221c2` with `arm-none-eabi-gcc` 8.2.1 and strips only debug sections with `arm-none-eabi-strip -g`.

Build times and section comparison before and after rebuilding:

| ELF | Build time | State | File size | `text` size | `text` SHA-256 prefix | `rodata` size | `datas` size | `bss` size | `.symtab` size | `boot_swap_tables` bytes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `oss_mcuboot_pr2199_move_broken.elf` | 70 s | before | 26,392 B | 21,716 B | `ed784bf19229a841` | 2,356 B | 192 B | 4,821 B | absent | `040104030402040104010403010403040104` |
| `oss_mcuboot_pr2199_move_broken.elf` | 70 s | after | 73,248 B | 21,608 B | `fa5c89e9c638b4c3` | 2,328 B | 192 B | 3,613 B | 24,352 B | `040104030402040104010403010403040104` |
| `oss_mcuboot_pr2199_move_fixed.elf` | 59 s | before | 26,552 B | 21,800 B | `262b8a46d0ca517a` | 2,420 B | 192 B | 4,821 B | absent | `040104030402040104010403010403040104` |
| `oss_mcuboot_pr2199_move_fixed.elf` | 59 s | after | 73,392 B | 21,692 B | `1399fe5de7f532be` | 2,392 B | 192 B | 3,613 B | 24,352 B | `040104030402040104010403010403040104` |
| `oss_mcuboot_head_offset.elf` | 75 s | before | 26,448 B | 21,828 B | `97710ca9028eb42b` | 2,368 B | 204 B | 4,993 B | absent | `04010403040104040104030404020401040104040301040304010404` |
| `oss_mcuboot_head_offset.elf` | 75 s | after | 75,628 B | 22,368 B | `8eaf224116879b9e` | 2,416 B | 192 B | 3,781 B | 25,184 B | `04010403040104040104030404020401040104040301040304010404` |

In `oss_mcuboot_pr2199_move_broken.elf` and `oss_mcuboot_pr2199_move_fixed.elf`, the 108-byte `text` reduction, 28-byte `rodata` reduction, and 1,208-byte `bss` reduction come from omitting the unused `segger` Zephyr module during targeted `west update`. In `oss_mcuboot_head_offset.elf`, the section size differences come from omitting `segger` and linking Zephyr minimal libc with `CONFIG_BOOTLOADER_SRAM_SIZE=256`.

Quick audit results before and after replacing the three ELFs under `docker://tardigrade-oss-validation:latest` with `--quick --workers 2 --no-assert-verdict`:

| Profile | ELF | Run | Control outcome | Calibrated writes | Calibrated erases | Fault points | Issue points | Recoveries | Wall time |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `mcuboot_pr2199_move_broken` | `oss_mcuboot_pr2199_move_broken.elf` | before | `success` on `exec` | 0 | 1 | 1 | 0 | 1 | 70.8 s |
| `mcuboot_pr2199_move_broken` | `oss_mcuboot_pr2199_move_broken.elf` | after | `success` on `exec` | 0 | 1 | 1 | 0 | 1 | 121.9 s |
| `mcuboot_pr2199_move_fixed` | `oss_mcuboot_pr2199_move_fixed.elf` | before | `success` on `exec` | 0 | 2 | 2 | 0 | 2 | 94.7 s |
| `mcuboot_pr2199_move_fixed` | `oss_mcuboot_pr2199_move_fixed.elf` | after | `success` on `exec` | 0 | 2 | 2 | 0 | 2 | 197.1 s |
| `mcuboot_offset_upgrade` | `oss_mcuboot_head_offset.elf` | before | `success` on `exec` | 10,370 | 14 | 9 | 0 | 9 | 372.3 s |
| `mcuboot_offset_upgrade` | `oss_mcuboot_head_offset.elf` | after | `success` on `exec` | 10,370 | 14 | 9 | 0 | 9 | 556.2 s |
| `mcuboot_offset_revert` | `oss_mcuboot_head_offset.elf` | before | `success` on `exec` | 10,379 | 17 | 6 | 0 | 6 | 230.1 s |
| `mcuboot_offset_revert` | `oss_mcuboot_head_offset.elf` | after | `success` on `exec` | 10,379 | 17 | 6 | 0 | 6 | 357.7 s |

## Scratch erase-direction coverage

The `7253f01c06e1` scratch build has `0x6e000` slots and a `0x10000`
scratch area with 4 KiB sectors. The `zephyr_slot0_padded.bin` and
`zephyr_slot1_padded.bin` images each occupy six sectors, so their swap uses
one scratch pass. Its temporary scratch trailer is erased before payload
is copied into scratch. The erase-direction fix at `f76fba706a66` applies
when scratch retains swap status while the slot trailer is swapped; the
six-sector images do not reach that erase.

There is no tracked replacement image for this regression: every MCUboot
image with a header at offset zero that fits these slots is smaller than
scratch. `zephyr_slot1_max.bin` has a `0x74000` payload and exceeds the
`0x6e000` slot. Offset-slot images begin with erased padding rather than an
image header. The defect fixtures are excluded from the tracked profiles.
Restoring coverage requires a valid nRF52840 image that fits the compiled
slots, reaches the slot trailer sector, and spans multiple scratch passes.
The image needs a `0x200` header, a supported signature or an explicit hash
bypass, and success criteria matching its version or image hash. The
vulnerable erase clears scratch payload before its valid trailer; a cut
there makes recovery trust partially erased scratch contents.

## Application image families and signing keys

Thirty-six of the 37 tracked `results/oss_validation/assets/*.bin` application images are signed with `third_party/zephyr_ws/bootloader/mcuboot/root-rsa-2048.pem` using `RSA2048_PSS` TLV `0x20`, `KEYHASH` TLV `0x01` value `fc5701dc6135e1323847bdc40f04d2e5bee5833b23c29f93593d00018cfa9994`, and `ih_hdr_size=0x200`. One file is an all-`0xff` erased slot binary.

| Family | Image count | Signing key | Header size `ih_hdr_size` | `--align` | `--slot-size` | Tracked images |
| --- | --- | --- | --- | --- | --- | --- |
| `erased_slot` | 1 | none | none | none | `0x76000` | `erased_slot_0x76000.bin` |
| `head_move_nrf52_seccounter` | 2 | `root-rsa-2048.pem` | `0x200` | `8` | `0x76000` | `zephyr_head_move_nrf52_seccounter_v1.bin`, `zephyr_head_move_nrf52_seccounter_v2.bin` |
| `head_move_nrf52` | 3 | `root-rsa-2048.pem` | `0x200` | `8` | `0x76000` | `zephyr_head_move_nrf52_slot0.bin`, `zephyr_head_move_nrf52_slot1.bin`, `zephyr_head_move_nrf52_slot1_verify_corrupt.bin` |
| `head_move_small` | 2 | `root-rsa-2048.pem` | `0x200` | `8` | `0x20000` | `zephyr_head_move_small_slot0.bin`, `zephyr_head_move_small_slot1.bin` |
| `head_move_stm32f4` | 2 | `root-rsa-2048.pem` | `0x200` | `8` | `0x60000` | `zephyr_head_move_stm32f4_slot0.bin`, `zephyr_head_move_stm32f4_slot1.bin` |
| `head_offset_nrf52` | 2 | `root-rsa-2048.pem` | `0x200` | `8` | `0x76000` | `zephyr_head_offset_nrf52_slot0.bin`, `zephyr_head_offset_nrf52_slot1.bin` |
| `head_offset_small` | 2 | `root-rsa-2048.pem` | `0x200` | `8` | `0x20000` | `zephyr_head_offset_small_slot0.bin`, `zephyr_head_offset_small_slot1.bin` |
| `head_offset_stm32f4` | 3 | `root-rsa-2048.pem` | `0x200` | `8` | `0x60000` | `zephyr_head_offset_stm32f4_slot0.bin`, `zephyr_head_offset_stm32f4_slot1.bin`, `zephyr_head_offset_stm32f4_slot1_offsetslot.bin` |
| `head_scratch_nrf52` | 2 | `root-rsa-2048.pem` | `0x200` | `8` | `0x6e000` | `zephyr_head_scratch_nrf52_slot0.bin`, `zephyr_head_scratch_nrf52_slot1.bin` |
| `head_scratch_small` | 2 | `root-rsa-2048.pem` | `0x200` | `8` | `0x20000` | `zephyr_head_scratch_small_slot0.bin`, `zephyr_head_scratch_small_slot1.bin` |
| `head_scratch_stm32f4` | 2 | `root-rsa-2048.pem` | `0x200` | `8` | `0x38000` | `zephyr_head_scratch_stm32f4_mirrored_slot0.bin`, `zephyr_head_scratch_stm32f4_mirrored_slot1.bin` |
| `head_scratch_stm32f4_pr2206` | 2 | `root-rsa-2048.pem` | `0x200` | `32` | `0x18000` | `zephyr_head_scratch_stm32f4_pr2206_slot0.bin`, `zephyr_head_scratch_stm32f4_pr2206_slot1.bin` |
| `pr3011_offset_6k` | 2 | `root-rsa-2048.pem` | `0x200` | `8` | `0x76000` | `zephyr_pr3011_offset_6k_slot0.bin`, `zephyr_pr3011_offset_6k_slot1.bin` |
| `pr_differential_nrf52` | 3 | `root-rsa-2048.pem` | `0x200` | `8` | `0x6e000` | `zephyr_slot0_padded.bin`, `zephyr_slot1_large.bin`, `zephyr_slot1_padded.bin` |
| `pr_differential_geom` | 3 | `root-rsa-2048.pem` | `0x200` | `8` | `0x76000` | `zephyr_slot1_max.bin`, `zephyr_slot1_offset_geom_full.bin`, `zephyr_slot1_offset_geom_full_offsetslot.bin` |
| `pr2206_scratch_geom` | 1 | `root-rsa-2048.pem` | `0x200` | `32` | `0x18000` | `zephyr_slot1_scratch_geom_pr2206.bin` |
| `pr2214_offset_nrf52` | 1 | `root-rsa-2048.pem` | `0x200` | `4` | `0x76000` | `zephyr_slot1_pr2214_swap_0x74000_offsetslot.bin` |
| `legacy_stm32f4` | 2 | `root-rsa-2048.pem` | `0x200` | `8` | `0x60000` | `zephyr_stm32f4_slot0.bin`, `zephyr_stm32f4_slot1.bin` |

The PR #3011 swap-offset pair was prepared from one Zephyr `hello_world`
build. The inputs retain 5,376 and 5,632 bytes, respectively, and replace the
reset target with a 16-byte Thumb stub at input offset `0x400` that writes
`0x0000C200` to VTOR and loops. MCUboot v2.5.0 `imgtool.py` then signed them
as versions `1.0.0+0` and `1.1.0+0` with the repository RSA root key, align
8, header size `0x200`, slot size `0x76000`, and no header padding. The
resulting 5,712-byte and 5,968-byte files each occupy two nRF52840 sectors.

The three small-slot secondary images (`zephyr_head_move_small_slot1.bin`,
`zephyr_head_offset_small_slot1.bin`, and `zephyr_head_scratch_small_slot1.bin`)
were rebuilt with `.github/workflows/mcuboot-head-zero-day.yml` (`build` job on
`ubuntu-22.04`: `MCUBOOT_BOOTSTRAP_SCOPE=head ./scripts/bootstrap_mcuboot_matrix_assets.sh`
followed by `./scripts/build_mcuboot_head_matrix.sh`), inputs
`mcuboot_ref=f84b9d3fd019fb1945e532924bee7a9c03c77373` and
`zephyr_ref=36940db938a8f4a1e919496793ed439850a221c2`, and the workflow's pinned
xPack GNU Arm Embedded 13.2.1 toolchain (`xpack-arm-none-eabi-gcc-13.2.1-1.1`,
linked at `$HOME/tools/gcc-arm-none-eabi-8-2018-q4-major`). Each pads the
compiled `nrf52840dk/nrf52840` Zephyr `hello_world` payload to 36,864 bytes
before signing with `root-rsa-2048.pem` (`--align 8`, `--header-size 0x200`,
`--slot-size 0x20000`, `--version 1.1.0+0`), producing a 37,200-byte (`0x9150`)
image with `ih_img_size=0x8e00`, `SHA256` TLV prefix `d8a0eae5adacf556`, and all
Cortex-M core exception vectors (reset vector `0x0000cf71`, NMI `0x0001033f`)
inside `[0x0000c200, 0x00015000)`. Only the three `*_small_slot1.bin` files were
replaced; the companion `oss_mcuboot_head_*_small.elf` bootloaders and
`*_small_slot0.bin` images remain from the earlier GNU Arm Embedded 8.2.1 matrix
build.

## Tracked MCUboot application image inventory

Thirty-one of the 37 tracked `.bin` files pass standard MCUboot header, `SHA256` TLV `0x10`, `KEYHASH` TLV `0x01`, and `RSA2048_PSS` TLV `0x20` verification at offset `0x0`, and 6 pass under explicit allowlist rules in `scripts/check_mcuboot_images.py`. The two `head_move_nrf52_seccounter` images also carry protected TLV `0x50` `SEC_CNT` values `1` and `2` inside a 12-byte protected TLV area `ih_protect_tlv_size=0xc`.

| Image | Family | Status | Slot offset | Magic | `ih_hdr_size` | `ih_img_size` | `ih_protect_tlv_size` | Version | `SHA256` TLV prefix | Signature TLV and key | Vector offset and reset vector | Build source | Direct profile references |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `erased_slot_0x76000.bin` | `erased_slot` | `allowlisted` | `0x0` | erased `0xff` | none | `0x76000` | none | none | none | none | none | `profiles/mcuboot_pr2199_move_broken.yaml:24 0x76000 bytes of 0xFF` | `mcuboot_pr2199_move_broken`, `mcuboot_pr2199_move_fixed` |
| `zephyr_head_move_nrf52_seccounter_v1.bin` | `head_move_nrf52_seccounter` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x4d94` | `0xc` | `1.0.0+0` | `36eeb1f76e817525` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000d1e5` | `scripts/bootstrap_mcuboot_matrix_assets.sh:1172-1179` | `mcuboot_head_move_nrf52_downgrade_rejected_seccounter`, `mcuboot_head_move_nrf52_downgrade_rejected_seccounter_phase2fault`, `mcuboot_head_move_nrf52_seccounter_downgrade_rc_injection`, `mcuboot_head_move_nrf52_upgrade_seccounter`, `mcuboot_head_move_nrf52_upgrade_seccounter_phase2fault` |
| `zephyr_head_move_nrf52_seccounter_v2.bin` | `head_move_nrf52_seccounter` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x4d94` | `0xc` | `2.0.0+0` | `77066113283bac51` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000d1e5` | `scripts/bootstrap_mcuboot_matrix_assets.sh:1182-1189` | `mcuboot_head_move_nrf52_downgrade_rejected_seccounter`, `mcuboot_head_move_nrf52_downgrade_rejected_seccounter_phase2fault`, `mcuboot_head_move_nrf52_seccounter_downgrade_rc_injection`, `mcuboot_head_move_nrf52_upgrade_seccounter`, `mcuboot_head_move_nrf52_upgrade_seccounter_phase2fault` |
| `zephyr_head_move_nrf52_slot0.bin` | `head_move_nrf52` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x4d94` | `0x0` | `1.0.0+0` | `c3957e6b54c9c89d` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000d1e5` | `scripts/build_mcuboot_head_matrix.sh:584` | `mcuboot_head_move_nrf52_revert`, `mcuboot_head_move_nrf52_revert_extended`, `mcuboot_head_move_nrf52_revert_extended_selftest`, `mcuboot_head_move_nrf52_revert_power_and_controller_faults`, `mcuboot_head_move_nrf52_revert_full_fault_coverage_nohashbypass`, `mcuboot_head_move_nrf52_revert_instruction_skip`, `mcuboot_head_move_nrf52_revert_nohashbypass`, `mcuboot_head_move_nrf52_revert_phase2fault`, `mcuboot_head_move_nrf52_revert_phase2fault_selftest`, `mcuboot_head_move_nrf52_revert_rc_injection`, `mcuboot_head_move_nrf52_revert_rc_injection_multiboot`, `mcuboot_head_move_nrf52_revert_rc_injection_selftest`, `mcuboot_head_move_nrf52_revert_write_faults`, `mcuboot_head_move_nrf52_revert_write_faults_long`, `mcuboot_head_move_nrf52_revert_write_faults_nohashbypass`, `mcuboot_head_move_nrf52_revert_write_faults_selftest`, `mcuboot_head_move_nrf52_upgrade`, `mcuboot_head_move_nrf52_upgrade_extended`, `mcuboot_head_move_nrf52_upgrade_extended_selftest`, `mcuboot_head_move_nrf52_upgrade_multifault`, `mcuboot_head_move_nrf52_upgrade_multifault_selftest`, `mcuboot_head_move_nrf52_upgrade_phase2fault`, `mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_candidates`, `mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_critical`, `mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_full`, `mcuboot_head_move_nrf52_verify_instruction_skip`, `mcuboot_head_move_nrf52_verify_instruction_skip_probe` |
| `zephyr_head_move_nrf52_slot1.bin` | `head_move_nrf52` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x8e00` | `0x0` | `1.1.0+0` | `4f23a503d2311cef` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000d1e5` | `scripts/build_mcuboot_head_matrix.sh:585` | `mcuboot_head_move_nrf52_revert`, `mcuboot_head_move_nrf52_revert_extended`, `mcuboot_head_move_nrf52_revert_extended_selftest`, `mcuboot_head_move_nrf52_revert_power_and_controller_faults`, `mcuboot_head_move_nrf52_revert_full_fault_coverage_nohashbypass`, `mcuboot_head_move_nrf52_revert_instruction_skip`, `mcuboot_head_move_nrf52_revert_nohashbypass`, `mcuboot_head_move_nrf52_revert_phase2fault`, `mcuboot_head_move_nrf52_revert_phase2fault_selftest`, `mcuboot_head_move_nrf52_revert_rc_injection`, `mcuboot_head_move_nrf52_revert_rc_injection_multiboot`, `mcuboot_head_move_nrf52_revert_rc_injection_selftest`, `mcuboot_head_move_nrf52_revert_write_faults`, `mcuboot_head_move_nrf52_revert_write_faults_long`, `mcuboot_head_move_nrf52_revert_write_faults_nohashbypass`, `mcuboot_head_move_nrf52_revert_write_faults_selftest`, `mcuboot_head_move_nrf52_upgrade`, `mcuboot_head_move_nrf52_upgrade_extended`, `mcuboot_head_move_nrf52_upgrade_extended_selftest`, `mcuboot_head_move_nrf52_upgrade_multifault`, `mcuboot_head_move_nrf52_upgrade_multifault_selftest`, `mcuboot_head_move_nrf52_upgrade_phase2fault`, `mcuboot_head_move_nrf52_verify_instruction_skip`, `mcuboot_head_move_nrf52_verify_instruction_skip_probe` |
| `zephyr_head_move_nrf52_slot1_verify_corrupt.bin` | `head_move_nrf52` | `allowlisted` | `0x0` | `0x96f3b83d` | `0x200` | `0x8e00` | `0x0` | `1.1.0+0` | `bd809dd71b385835` mismatch | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000c7fd` | `scripts/build_mcuboot_head_matrix.sh:585 + 1-byte corruption at 0x7c00` | `mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_candidates`, `mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_critical`, `mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_full` |
| `zephyr_head_move_small_slot0.bin` | `head_move_small` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x4d94` | `0x0` | `1.0.0+0` | `c3957e6b54c9c89d` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000d1e5` | `scripts/build_mcuboot_head_matrix.sh:628` | `mcuboot_head_move_small_upgrade` |
| `zephyr_head_move_small_slot1.bin` | `head_move_small` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x8e00` | `0x0` | `1.1.0+0` | `d8a0eae5adacf556` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000cf71` | `scripts/build_mcuboot_head_matrix.sh:719` | `mcuboot_head_move_small_upgrade` |
| `zephyr_head_move_stm32f4_slot0.bin` | `head_move_stm32f4` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x3d4c` | `0x0` | `1.0.0+0` | `2599278c53ae433c` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x08021131` | `scripts/build_mcuboot_head_matrix.sh:602` | `mcuboot_head_move_stm32f4_fast_revert`, `mcuboot_head_move_stm32f4_fast_upgrade`, `mcuboot_head_move_stm32f4_revert`, `mcuboot_head_move_stm32f4_revert_driver_error`, `mcuboot_head_move_stm32f4_revert_driver_error_selftest`, `mcuboot_head_move_stm32f4_revert_selftest`, `mcuboot_head_move_stm32f4_upgrade` |
| `zephyr_head_move_stm32f4_slot1.bin` | `head_move_stm32f4` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x8e00` | `0x0` | `1.1.0+0` | `e1c7d400cd4ddfd1` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x08021131` | `scripts/build_mcuboot_head_matrix.sh:603` | `mcuboot_head_move_stm32f4_fast_revert`, `mcuboot_head_move_stm32f4_fast_upgrade`, `mcuboot_head_move_stm32f4_revert`, `mcuboot_head_move_stm32f4_revert_driver_error`, `mcuboot_head_move_stm32f4_revert_driver_error_selftest`, `mcuboot_head_move_stm32f4_revert_selftest`, `mcuboot_head_move_stm32f4_upgrade` |
| `zephyr_head_offset_nrf52_slot0.bin` | `head_offset_nrf52` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x4d94` | `0x0` | `1.0.0+0` | `c3957e6b54c9c89d` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000d1e5` | `scripts/build_mcuboot_head_matrix.sh:646` | `mcuboot_head_offset_nrf52_revert`, `mcuboot_head_offset_nrf52_revert_extended`, `mcuboot_head_offset_nrf52_revert_nohashbypass`, `mcuboot_head_offset_nrf52_revert_phase2fault`, `mcuboot_head_offset_nrf52_revert_rc_injection_multiboot`, `mcuboot_head_offset_nrf52_upgrade`, `mcuboot_head_offset_nrf52_upgrade_multifault`, `mcuboot_head_offset_nrf52_upgrade_phase2fault` |
| `zephyr_head_offset_nrf52_slot1.bin` | `head_offset_nrf52` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x8e00` | `0x0` | `1.1.0+0` | `4f23a503d2311cef` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000d1e5` | `scripts/build_mcuboot_head_matrix.sh:647` | `mcuboot_head_offset_nrf52_revert`, `mcuboot_head_offset_nrf52_revert_extended`, `mcuboot_head_offset_nrf52_revert_nohashbypass`, `mcuboot_head_offset_nrf52_revert_phase2fault`, `mcuboot_head_offset_nrf52_revert_rc_injection_multiboot`, `mcuboot_head_offset_nrf52_upgrade`, `mcuboot_head_offset_nrf52_upgrade_multifault`, `mcuboot_head_offset_nrf52_upgrade_phase2fault` |
| `zephyr_head_offset_small_slot0.bin` | `head_offset_small` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x4d94` | `0x0` | `1.0.0+0` | `c3957e6b54c9c89d` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000d1e5` | `scripts/build_mcuboot_head_matrix.sh:667` | `mcuboot_head_offset_small_upgrade` |
| `zephyr_head_offset_small_slot1.bin` | `head_offset_small` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x8e00` | `0x0` | `1.1.0+0` | `d8a0eae5adacf556` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000cf71` | `scripts/build_mcuboot_head_matrix.sh:758` | `mcuboot_head_offset_small_upgrade` |
| `zephyr_head_offset_stm32f4_slot0.bin` | `head_offset_stm32f4` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x3d4c` | `0x0` | `1.0.0+0` | `2599278c53ae433c` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x08021131` | `scripts/build_mcuboot_head_matrix.sh:655` | `mcuboot_head_offset_stm32f4_fast_revert`, `mcuboot_head_offset_stm32f4_fast_upgrade`, `mcuboot_head_offset_stm32f4_revert`, `mcuboot_head_offset_stm32f4_upgrade` |
| `zephyr_head_offset_stm32f4_slot1.bin` | `head_offset_stm32f4` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x8e00` | `0x0` | `1.1.0+0` | `e1c7d400cd4ddfd1` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x08021131` | `scripts/build_mcuboot_head_matrix.sh:656` | `mcuboot_head_offset_stm32f4_fast_revert`, `mcuboot_head_offset_stm32f4_fast_upgrade`, `mcuboot_head_offset_stm32f4_revert`, `mcuboot_head_offset_stm32f4_upgrade` |
| `zephyr_head_offset_stm32f4_slot1_offsetslot.bin` | `head_offset_stm32f4` | `allowlisted` | `0x20000` | `0x96f3b83d` | `0x200` | `0x8e00` | `0x0` | `1.1.0+0` | `e1c7d400cd4ddfd1` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x08021131` | `scripts/build_mcuboot_head_matrix.sh:657-660` | unreferenced |
| `zephyr_head_scratch_nrf52_slot0.bin` | `head_scratch_nrf52` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x4d94` | `0x0` | `1.0.0+0` | `c3957e6b54c9c89d` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000d1e5` | `scripts/build_mcuboot_head_matrix.sh:593` | `mcuboot_head_scratch_nrf52_revert`, `mcuboot_head_scratch_nrf52_revert_extended`, `mcuboot_head_scratch_nrf52_revert_phase2fault`, `mcuboot_head_scratch_nrf52_revert_rc_injection_multiboot`, `mcuboot_head_scratch_nrf52_upgrade`, `mcuboot_head_scratch_nrf52_upgrade_extended`, `mcuboot_head_scratch_nrf52_upgrade_multifault`, `mcuboot_head_scratch_nrf52_upgrade_phase2fault` |
| `zephyr_head_scratch_nrf52_slot1.bin` | `head_scratch_nrf52` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x8e00` | `0x0` | `1.1.0+0` | `4f23a503d2311cef` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000d1e5` | `scripts/build_mcuboot_head_matrix.sh:594` | `mcuboot_head_scratch_nrf52_revert`, `mcuboot_head_scratch_nrf52_revert_extended`, `mcuboot_head_scratch_nrf52_revert_phase2fault`, `mcuboot_head_scratch_nrf52_revert_rc_injection_multiboot`, `mcuboot_head_scratch_nrf52_upgrade`, `mcuboot_head_scratch_nrf52_upgrade_extended`, `mcuboot_head_scratch_nrf52_upgrade_multifault`, `mcuboot_head_scratch_nrf52_upgrade_phase2fault` |
| `zephyr_head_scratch_small_slot0.bin` | `head_scratch_small` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x4d94` | `0x0` | `1.0.0+0` | `c3957e6b54c9c89d` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000d1e5` | `scripts/build_mcuboot_head_matrix.sh:637` | `mcuboot_head_scratch_small_upgrade` |
| `zephyr_head_scratch_small_slot1.bin` | `head_scratch_small` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x8e00` | `0x0` | `1.1.0+0` | `d8a0eae5adacf556` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000cf71` | `scripts/build_mcuboot_head_matrix.sh:728` | `mcuboot_head_scratch_small_upgrade` |
| `zephyr_head_scratch_stm32f4_mirrored_slot0.bin` | `head_scratch_stm32f4` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x3d4c` | `0x0` | `1.0.0+0` | `5df9697ac160679e` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x08009131` | `scripts/build_mcuboot_head_matrix.sh:612` | `mcuboot_head_scratch_stm32f4_fast_upgrade`, `mcuboot_head_scratch_stm32f4_upgrade`, `mcuboot_head_scratch_stm32f4_writeback` |
| `zephyr_head_scratch_stm32f4_mirrored_slot1.bin` | `head_scratch_stm32f4` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x8e00` | `0x0` | `1.1.0+0` | `3f77a895ab76989a` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x08009131` | `scripts/build_mcuboot_head_matrix.sh:613` | `mcuboot_head_scratch_stm32f4_fast_upgrade`, `mcuboot_head_scratch_stm32f4_upgrade`, `mcuboot_head_scratch_stm32f4_writeback` |
| `zephyr_head_scratch_stm32f4_pr2206_slot0.bin` | `head_scratch_stm32f4_pr2206` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x3d4c` | `0x0` | `1.0.0+0` | `5df9697ac160679e` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x08009131` | `scripts/build_mcuboot_head_matrix.sh:619; scripts/bootstrap_mcuboot_matrix_assets.sh:740-742` | `mcuboot_pr2206_scratch_geom_broken`, `mcuboot_pr2206_scratch_geom_fixed`, `mcuboot_pr2214_offset_geom_broken`, `mcuboot_pr2214_offset_geom_fixed` |
| `zephyr_head_scratch_stm32f4_pr2206_slot1.bin` | `head_scratch_stm32f4_pr2206` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x8e00` | `0x0` | `1.1.0+0` | `3f77a895ab76989a` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x08009131` | `scripts/build_mcuboot_head_matrix.sh:620; scripts/bootstrap_mcuboot_matrix_assets.sh:743-745` | unreferenced |
| `zephyr_pr3011_offset_6k_slot0.bin` | `pr3011_offset_6k` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x1300` | `0x0` | `1.0.0+0` | `351a0b86d002aa0e` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000c401` | `docs/mcuboot-asset-provenance.md` PR #3011 swap-offset image pair | `mcuboot_pr3011_offset_broken`, `mcuboot_pr3011_offset_fixed` |
| `zephyr_pr3011_offset_6k_slot1.bin` | `pr3011_offset_6k` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x1400` | `0x0` | `1.1.0+0` | `462dd59f50761058` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000c401` | `docs/mcuboot-asset-provenance.md` PR #3011 swap-offset image pair | `mcuboot_pr3011_offset_broken`, `mcuboot_pr3011_offset_fixed` |
| `zephyr_slot0_padded.bin` | `pr_differential_nrf52` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x4d94` | `0x0` | `1.0.0+0` | `c3957e6b54c9c89d` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000d1e5` | `scripts/bootstrap_mcuboot_matrix_assets.sh:734-736` | `mcuboot_head_revert`, `mcuboot_head_upgrade`, `mcuboot_offset_revert`, `mcuboot_offset_upgrade`, `mcuboot_partial_staging`, `mcuboot_pr2100_broken`, `mcuboot_pr2100_broken_discovery`, `mcuboot_pr2100_fixed`, `mcuboot_pr2100_fixed_discovery`, `mcuboot_pr2109_scratch_broken`, `mcuboot_pr2109_scratch_fixed`, `mcuboot_pr2109_scratch_fixed_bit_corruption`, `mcuboot_pr2109_scratch_fixed_silent`, `mcuboot_pr2199_move_broken`, `mcuboot_pr2199_move_fixed`, `mcuboot_pr2214_offset_broken`, `mcuboot_pr2214_offset_fixed`, `mcuboot_scratch_fixed`, `mcuboot_scratch_fixed_discovery`, `mcuboot_swap_current` |
| `zephyr_slot1_large.bin` | `pr_differential_nrf52` | `allowlisted` | `0x0` | `0x96f3b83d` | `0x200` | `0x8a78` | `0x0` | `1.0.1+0` | `df8a5cd555b76a62` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000c81d` | `profiles/mcuboot_pr2109_scratch_broken.yaml:26 commit 4295e59` | `mcuboot_pr2109_scratch_broken`, `mcuboot_pr2109_scratch_fixed`, `mcuboot_pr2109_scratch_fixed_bit_corruption`, `mcuboot_pr2109_scratch_fixed_silent` |
| `zephyr_slot1_max.bin` | `pr_differential_geom` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x74000` | `0x0` | `1.0.1+0` | `1ba1f83ac671586f` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000d1e5` | `scripts/bootstrap_mcuboot_matrix_assets.sh:778,783-785` | unreferenced |
| `zephyr_slot1_offset_geom_full.bin` | `pr_differential_geom` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x7cb0` | `0x0` | `2.1.0+0` | `310622ae0f7b0189` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x08009131` | `scripts/bootstrap_mcuboot_matrix_assets.sh:918-925` | unreferenced |
| `zephyr_slot1_offset_geom_full_offsetslot.bin` | `pr_differential_geom` | `allowlisted` | `0x4000` | `0x96f3b83d` | `0x200` | `0x7cb0` | `0x0` | `2.1.0+0` | `310622ae0f7b0189` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x08009131` | `scripts/bootstrap_mcuboot_matrix_assets.sh:926-929` | `mcuboot_pr2214_offset_geom_broken`, `mcuboot_pr2214_offset_geom_fixed` |
| `zephyr_slot1_padded.bin` | `pr_differential_nrf52` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x4d94` | `0x0` | `1.0.1+0` | `45516615259ad56f` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000d1e5` | `scripts/bootstrap_mcuboot_matrix_assets.sh:737-739` | `mcuboot_head_revert`, `mcuboot_head_upgrade`, `mcuboot_offset_revert`, `mcuboot_offset_upgrade`, `mcuboot_partial_staging`, `mcuboot_pr2100_broken`, `mcuboot_pr2100_broken_discovery`, `mcuboot_pr2100_fixed`, `mcuboot_pr2100_fixed_discovery`, `mcuboot_scratch_fixed`, `mcuboot_scratch_fixed_discovery`, `mcuboot_swap_current` |
| `zephyr_slot1_pr2214_swap_0x74000_offsetslot.bin` | `pr2214_offset_nrf52` | `allowlisted` | `0x1000` | `0x96f3b83d` | `0x200` | `0x73cb0` | `0x0` | `1.2.0+0` | `b1fc3ecd18c3d7b7` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0000d1e5` | `scripts/bootstrap_mcuboot_matrix_assets.sh:697-709` | `mcuboot_pr2214_offset_broken`, `mcuboot_pr2214_offset_fixed` |
| `zephyr_slot1_scratch_geom_pr2206.bin` | `pr2206_scratch_geom` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x7a00` | `0x0` | `2.0.0+0` | `234f00e09a641c8a` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x08009131` | `scripts/bootstrap_mcuboot_matrix_assets.sh:build_pr2206_scratch_geom_images` | `mcuboot_pr2206_scratch_geom_broken`, `mcuboot_pr2206_scratch_geom_fixed` |
| `zephyr_stm32f4_slot0.bin` | `legacy_stm32f4` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x3c08` | `0x0` | `1.0.0+0` | `8ad68156c80ecb33` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0802110d` | `scripts/bootstrap_mcuboot_matrix_assets.sh:790-792` | `mcuboot_stm32f4_upgrade` |
| `zephyr_stm32f4_slot1.bin` | `legacy_stm32f4` | `ok` | `0x0` | `0x96f3b83d` | `0x200` | `0x3c08` | `0x0` | `2.0.0+0` | `893a34380922e128` match | `RSA-2048-PSS` `root-rsa-2048.pem` | `0x200` / `0x0802110d` | `scripts/bootstrap_mcuboot_matrix_assets.sh:793-795` | `mcuboot_stm32f4_upgrade` |

## Allowlisted application images

Six tracked `.bin` files in `results/oss_validation/assets/` are allowlisted in `scripts/check_mcuboot_images.py` across three categories: 1 `unsigned`, 4 `padded`, and 1 `corrupted`. For each padded or corrupted image, `scripts/check_mcuboot_images.py` strips the prefix or post-sign zero pad or restores the single flipped byte and verifies the underlying `RSA2048_PSS` signature against `root-rsa-2048.pem`.

| Image | Category | Verification performed by `scripts/check_mcuboot_images.py` | Reason |
| --- | --- | --- | --- |
| `erased_slot_0x76000.bin` | `unsigned` | Verifies file size is `0x76000` bytes and every byte is `0xff` | `0x76000` bytes of `0xff` representing an erased secondary slot for `mcuboot_pr2199_move_broken` and `mcuboot_pr2199_move_fixed` stuck-revert profiles |
| `zephyr_head_offset_stm32f4_slot1_offsetslot.bin` | `padded` | Verifies `0x20000` leading `0xff` bytes and verifies `SHA256` TLV plus `RSA2048_PSS` signature of the embedded image at offset `0x20000` | Prepended with `0x20000` bytes of `0xff`, matching one STM32F4 erase sector, by `make_offset_slot_image` in `scripts/build_mcuboot_head_matrix.sh:657-660` for `MCUBOOT_SWAP_USING_OFFSET` secondary-slot staging; embedded image at `0x20000` verifies against `root-rsa-2048.pem` |
| `zephyr_slot1_offset_geom_full_offsetslot.bin` | `padded` | Verifies `0x4000` leading `0xff` bytes and verifies `SHA256` TLV plus `RSA2048_PSS` signature of the embedded image at offset `0x4000` | Prepended with `0x4000` bytes of `0xff`, matching one STM32F4 16 KiB erase sector, by `make_offset_slot_image` in `scripts/bootstrap_mcuboot_matrix_assets.sh:926-929` for `mcuboot_pr2214_offset_geom_broken` and `mcuboot_pr2214_offset_geom_fixed` secondary-slot staging; embedded image at `0x4000` verifies against `root-rsa-2048.pem` |
| `zephyr_slot1_pr2214_swap_0x74000_offsetslot.bin` | `padded` | Verifies `0x1000` leading `0xff` bytes and verifies `SHA256` TLV plus `RSA2048_PSS` signature of the embedded image at offset `0x1000` | Prepended with `0x1000` bytes of `0xff`, matching one nRF52840 erase sector, by `make_offset_slot_image` in `scripts/bootstrap_mcuboot_matrix_assets.sh:706-709` for `mcuboot_pr2214_offset_broken` and `mcuboot_pr2214_offset_fixed` secondary-slot staging; embedded image at `0x1000` verifies against `root-rsa-2048.pem` |
| `zephyr_slot1_large.bin` | `padded` | Verifies `SHA256` TLV at `ih_img_size=0x8a78`, confirms bytes `0x4c78..0x8c78` are zero, reconstructs the pre-pad header with `ih_img_size=0x4a78`, and verifies the `RSA2048_PSS` signature | Payload zero-padded from `0x4a78` to `0x8a78` bytes by adding `0x4000` zeros with `SHA256` TLV recomputed after signing with `root-rsa-2048.pem` so `mcuboot_pr2109_scratch_broken` and `mcuboot_pr2109_scratch_fixed` have 19 KB slot0 and 36 KB slot1 images; pre-pad `0x4a78` payload verifies against `root-rsa-2048.pem` |
| `zephyr_head_move_nrf52_slot1_verify_corrupt.bin` | `corrupted` | Verifies byte `0x7c00` is `0x01`, restores `0x00` at `0x7c00`, and verifies both the `SHA256` TLV and the `RSA2048_PSS` signature | Payload byte at offset `0x7c00` flipped from `0x00` to `0x01` after signing with `root-rsa-2048.pem` to produce a deliberately corrupted staging image for `mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_candidates`, `mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_critical`, and `mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_full`; restoring byte `0x7c00` to `0x00` matches the stored `SHA256` TLV and `root-rsa-2048.pem` signature |

## Profile image header and vector table cross-check

All 102 MCUboot profiles in `profiles/*.yaml` match on bootloader ELF `slot0_partition` base, profile `memory.slots.exec.base`, image `ih_hdr_size`, image vector table offset, and application reset vector range when checked with `python3 scripts/check_mcuboot_images.py --check-profiles`:

The security-counter downgrade return-code negative control
(`mcuboot_head_move_nrf52_seccounter_downgrade_rc_injection.yaml`) uses
`0xc000` for exec and `0x82000` for staging, each with size `0x76000`,
matching the flash map compiled into its bootloader ELF. The update trailer
belongs at the end of that staging slot.
The clean downgrade rejection performs 118 staging-sector erases and zero
flash programs. Its campaign includes `interrupted_erase` to cut those
erases, retaining `rc_injection` and `power_loss` for write-producing paths.

| Profile | Bootloader ELF | ELF `slot0_partition` base / size | Profile `exec` base / size | Profile `vector_table_offset` | `exec` image `ih_hdr_size` / vec / reset | `staging` image `ih_hdr_size` / vec / reset | Cross-check status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `mcuboot_head_move_nrf52_downgrade_rejected_seccounter.yaml` | `oss_mcuboot_head_move_nrf52_seccounter.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_seccounter_v2.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_seccounter_v1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_downgrade_rejected_seccounter_phase2fault.yaml` | `oss_mcuboot_head_move_nrf52_seccounter.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_seccounter_v2.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_seccounter_v1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert_extended.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert_extended_selftest.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert_power_and_controller_faults.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert_full_fault_coverage_nohashbypass.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert_instruction_skip.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert_nohashbypass.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert_phase2fault.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert_phase2fault_selftest.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert_rc_injection.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert_rc_injection_multiboot.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert_rc_injection_selftest.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert_write_faults.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert_write_faults_long.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert_write_faults_nohashbypass.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_revert_write_faults_selftest.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_seccounter_downgrade_rc_injection.yaml` | `oss_mcuboot_head_move_nrf52_seccounter.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_seccounter_v2.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_seccounter_v1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_upgrade.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_upgrade_extended.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_upgrade_extended_selftest.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_upgrade_multifault.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_upgrade_multifault_selftest.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_upgrade_phase2fault.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_upgrade_seccounter.yaml` | `oss_mcuboot_head_move_nrf52_seccounter.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_seccounter_v1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_seccounter_v2.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_upgrade_seccounter_phase2fault.yaml` | `oss_mcuboot_head_move_nrf52_seccounter.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_seccounter_v1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_seccounter_v2.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_candidates.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot1_verify_corrupt.bin`: `0x200` / `0x200` / `0x0000c7fd` | `ok` |
| `mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_critical.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot1_verify_corrupt.bin`: `0x200` / `0x200` / `0x0000c7fd` | `ok` |
| `mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_full.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot1_verify_corrupt.bin`: `0x200` / `0x200` / `0x0000c7fd` | `ok` |
| `mcuboot_head_move_nrf52_verify_instruction_skip.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_nrf52_verify_instruction_skip_probe.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_move_small_upgrade.yaml` | `oss_mcuboot_head_move_small.elf` | `0x0000c000` / `0x20000` | `0x0000c000` / `0x20000` | default `0x200` | `zephyr_head_move_small_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_small_slot1.bin`: `0x200` / `0x200` / `0x0000cf71` | `ok` |
| `mcuboot_head_move_stm32f4_fast_revert.yaml` | `oss_mcuboot_head_move_stm32f4.elf` | `0x08020000` / `0x60000` | `0x08020000` / `0x60000` | default `0x200` | `zephyr_head_move_stm32f4_slot1.bin`: `0x200` / `0x200` / `0x08021131` | `zephyr_head_move_stm32f4_slot0.bin`: `0x200` / `0x200` / `0x08021131` | `ok` |
| `mcuboot_head_move_stm32f4_fast_upgrade.yaml` | `oss_mcuboot_head_move_stm32f4.elf` | `0x08020000` / `0x60000` | `0x08020000` / `0x60000` | default `0x200` | `zephyr_head_move_stm32f4_slot0.bin`: `0x200` / `0x200` / `0x08021131` | `zephyr_head_move_stm32f4_slot1.bin`: `0x200` / `0x200` / `0x08021131` | `ok` |
| `mcuboot_head_move_stm32f4_revert.yaml` | `oss_mcuboot_head_move_stm32f4.elf` | `0x08020000` / `0x60000` | `0x08020000` / `0x60000` | default `0x200` | `zephyr_head_move_stm32f4_slot1.bin`: `0x200` / `0x200` / `0x08021131` | `zephyr_head_move_stm32f4_slot0.bin`: `0x200` / `0x200` / `0x08021131` | `ok` |
| `mcuboot_head_move_stm32f4_revert_driver_error.yaml` | `oss_mcuboot_head_move_stm32f4.elf` | `0x08020000` / `0x60000` | `0x08020000` / `0x60000` | default `0x200` | `zephyr_head_move_stm32f4_slot1.bin`: `0x200` / `0x200` / `0x08021131` | `zephyr_head_move_stm32f4_slot0.bin`: `0x200` / `0x200` / `0x08021131` | `ok` |
| `mcuboot_head_move_stm32f4_revert_driver_error_selftest.yaml` | `oss_mcuboot_head_move_stm32f4.elf` | `0x08020000` / `0x60000` | `0x08020000` / `0x60000` | default `0x200` | `zephyr_head_move_stm32f4_slot1.bin`: `0x200` / `0x200` / `0x08021131` | `zephyr_head_move_stm32f4_slot0.bin`: `0x200` / `0x200` / `0x08021131` | `ok` |
| `mcuboot_head_move_stm32f4_revert_selftest.yaml` | `oss_mcuboot_head_move_stm32f4.elf` | `0x08020000` / `0x60000` | `0x08020000` / `0x60000` | default `0x200` | `zephyr_head_move_stm32f4_slot1.bin`: `0x200` / `0x200` / `0x08021131` | `zephyr_head_move_stm32f4_slot0.bin`: `0x200` / `0x200` / `0x08021131` | `ok` |
| `mcuboot_head_move_stm32f4_upgrade.yaml` | `oss_mcuboot_head_move_stm32f4.elf` | `0x08020000` / `0x60000` | `0x08020000` / `0x60000` | default `0x200` | `zephyr_head_move_stm32f4_slot0.bin`: `0x200` / `0x200` / `0x08021131` | `zephyr_head_move_stm32f4_slot1.bin`: `0x200` / `0x200` / `0x08021131` | `ok` |
| `mcuboot_head_offset_nrf52_revert.yaml` | `oss_mcuboot_head_offset_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_offset_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_offset_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_offset_nrf52_revert_extended.yaml` | `oss_mcuboot_head_offset_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_offset_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_offset_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_offset_nrf52_revert_nohashbypass.yaml` | `oss_mcuboot_head_offset_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_offset_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_offset_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_offset_nrf52_revert_phase2fault.yaml` | `oss_mcuboot_head_offset_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_offset_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_offset_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_offset_nrf52_revert_rc_injection_multiboot.yaml` | `oss_mcuboot_head_offset_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_offset_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_offset_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_offset_nrf52_upgrade.yaml` | `oss_mcuboot_head_offset_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_offset_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_offset_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_offset_nrf52_upgrade_multifault.yaml` | `oss_mcuboot_head_offset_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_offset_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_offset_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_offset_nrf52_upgrade_phase2fault.yaml` | `oss_mcuboot_head_offset_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_offset_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_offset_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_offset_small_upgrade.yaml` | `oss_mcuboot_head_offset_small.elf` | `0x0000c000` / `0x20000` | `0x0000c000` / `0x20000` | default `0x200` | `zephyr_head_offset_small_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_offset_small_slot1.bin`: `0x200` / `0x200` / `0x0000cf71` | `ok` |
| `mcuboot_head_offset_stm32f4_fast_revert.yaml` | `oss_mcuboot_head_offset_stm32f4.elf` | `0x08020000` / `0x60000` | `0x08020000` / `0x60000` | default `0x200` | `zephyr_head_offset_stm32f4_slot1.bin`: `0x200` / `0x200` / `0x08021131` | `zephyr_head_offset_stm32f4_slot0.bin`: `0x200` / `0x200` / `0x08021131` | `ok` |
| `mcuboot_head_offset_stm32f4_fast_upgrade.yaml` | `oss_mcuboot_head_offset_stm32f4.elf` | `0x08020000` / `0x60000` | `0x08020000` / `0x60000` | default `0x200` | `zephyr_head_offset_stm32f4_slot0.bin`: `0x200` / `0x200` / `0x08021131` | `zephyr_head_offset_stm32f4_slot1.bin`: `0x200` / `0x200` / `0x08021131` | `ok` |
| `mcuboot_head_offset_stm32f4_revert.yaml` | `oss_mcuboot_head_offset_stm32f4.elf` | `0x08020000` / `0x60000` | `0x08020000` / `0x60000` | default `0x200` | `zephyr_head_offset_stm32f4_slot1.bin`: `0x200` / `0x200` / `0x08021131` | `zephyr_head_offset_stm32f4_slot0.bin`: `0x200` / `0x200` / `0x08021131` | `ok` |
| `mcuboot_head_offset_stm32f4_upgrade.yaml` | `oss_mcuboot_head_offset_stm32f4.elf` | `0x08020000` / `0x60000` | `0x08020000` / `0x60000` | default `0x200` | `zephyr_head_offset_stm32f4_slot0.bin`: `0x200` / `0x200` / `0x08021131` | `zephyr_head_offset_stm32f4_slot1.bin`: `0x200` / `0x200` / `0x08021131` | `ok` |
| `mcuboot_head_revert.yaml` | `oss_mcuboot_head.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_slot1_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_scratch_nrf52_revert.yaml` | `oss_mcuboot_head_scratch_nrf52.elf` | `0x0000c000` / `0x6e000` | `0x0000c000` / `0x6e000` | default `0x200` | `zephyr_head_scratch_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_scratch_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_scratch_nrf52_revert_extended.yaml` | `oss_mcuboot_head_scratch_nrf52.elf` | `0x0000c000` / `0x6e000` | `0x0000c000` / `0x6e000` | default `0x200` | `zephyr_head_scratch_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_scratch_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_scratch_nrf52_revert_phase2fault.yaml` | `oss_mcuboot_head_scratch_nrf52.elf` | `0x0000c000` / `0x6e000` | `0x0000c000` / `0x6e000` | default `0x200` | `zephyr_head_scratch_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_scratch_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_scratch_nrf52_revert_rc_injection_multiboot.yaml` | `oss_mcuboot_head_scratch_nrf52.elf` | `0x0000c000` / `0x6e000` | `0x0000c000` / `0x6e000` | default `0x200` | `zephyr_head_scratch_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_scratch_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_scratch_nrf52_upgrade.yaml` | `oss_mcuboot_head_scratch_nrf52.elf` | `0x0000c000` / `0x6e000` | `0x0000c000` / `0x6e000` | default `0x200` | `zephyr_head_scratch_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_scratch_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_scratch_nrf52_upgrade_extended.yaml` | `oss_mcuboot_head_scratch_nrf52.elf` | `0x0000c000` / `0x6e000` | `0x0000c000` / `0x6e000` | default `0x200` | `zephyr_head_scratch_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_scratch_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_scratch_nrf52_upgrade_multifault.yaml` | `oss_mcuboot_head_scratch_nrf52.elf` | `0x0000c000` / `0x6e000` | `0x0000c000` / `0x6e000` | default `0x200` | `zephyr_head_scratch_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_scratch_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_scratch_nrf52_upgrade_phase2fault.yaml` | `oss_mcuboot_head_scratch_nrf52.elf` | `0x0000c000` / `0x6e000` | `0x0000c000` / `0x6e000` | default `0x200` | `zephyr_head_scratch_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_scratch_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_head_scratch_small_upgrade.yaml` | `oss_mcuboot_head_scratch_small.elf` | `0x0000c000` / `0x20000` | `0x0000c000` / `0x20000` | default `0x200` | `zephyr_head_scratch_small_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_scratch_small_slot1.bin`: `0x200` / `0x200` / `0x0000cf71` | `ok` |
| `mcuboot_head_scratch_stm32f4_fast_upgrade.yaml` | `oss_mcuboot_head_scratch_stm32f4.elf` | `0x08008000` / `0x38000` | `0x08008000` / `0x38000` | default `0x200` | `zephyr_head_scratch_stm32f4_mirrored_slot0.bin`: `0x200` / `0x200` / `0x08009131` | `zephyr_head_scratch_stm32f4_mirrored_slot1.bin`: `0x200` / `0x200` / `0x08009131` | `ok` |
| `mcuboot_head_scratch_stm32f4_upgrade.yaml` | `oss_mcuboot_head_scratch_stm32f4.elf` | `0x08008000` / `0x38000` | `0x08008000` / `0x38000` | `image_header` (`0x200`) | `zephyr_head_scratch_stm32f4_mirrored_slot0.bin`: `0x200` / `0x200` / `0x08009131` | `zephyr_head_scratch_stm32f4_mirrored_slot1.bin`: `0x200` / `0x200` / `0x08009131` | `ok` |
| `mcuboot_head_scratch_stm32f4_writeback.yaml` | `oss_mcuboot_head_scratch_stm32f4.elf` | `0x08008000` / `0x38000` | `0x08008000` / `0x38000` | `image_header` (`0x200`) | `zephyr_head_scratch_stm32f4_mirrored_slot0.bin`: `0x200` / `0x200` / `0x08009131` | `zephyr_head_scratch_stm32f4_mirrored_slot1.bin`: `0x200` / `0x200` / `0x08009131` | `ok` |
| `mcuboot_head_upgrade.yaml` | `oss_mcuboot_head.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot1_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_offset_revert.yaml` | `oss_mcuboot_head_offset.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_slot1_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_offset_upgrade.yaml` | `oss_mcuboot_head_offset.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot1_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_partial_staging.yaml` | `oss_mcuboot_head.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot1_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_pr2100_broken.yaml` | `oss_mcuboot_pr2100_broken.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_slot1_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_pr2100_broken_discovery.yaml` | `oss_mcuboot_pr2100_broken.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_slot1_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_pr2100_fixed.yaml` | `oss_mcuboot_pr2100_fixed.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_slot1_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_pr2100_fixed_discovery.yaml` | `oss_mcuboot_pr2100_fixed.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_slot1_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_pr2109_scratch_broken.yaml` | `oss_mcuboot_pr2109_scratch_broken.elf` | `0x0000c000` / `0x6e000` | `0x0000c000` / `0x6e000` | default `0x200` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot1_large.bin`: `0x200` / `0x200` / `0x0000c81d` | `ok` |
| `mcuboot_pr2109_scratch_fixed.yaml` | `oss_mcuboot_pr2109_scratch_fixed.elf` | `0x0000c000` / `0x6e000` | `0x0000c000` / `0x6e000` | default `0x200` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot1_large.bin`: `0x200` / `0x200` / `0x0000c81d` | `ok` |
| `mcuboot_pr2109_scratch_fixed_bit_corruption.yaml` | `oss_mcuboot_pr2109_scratch_fixed.elf` | `0x0000c000` / `0x6e000` | `0x0000c000` / `0x6e000` | default `0x200` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot1_large.bin`: `0x200` / `0x200` / `0x0000c81d` | `ok` |
| `mcuboot_pr2109_scratch_fixed_silent.yaml` | `oss_mcuboot_pr2109_scratch_fixed.elf` | `0x0000c000` / `0x6e000` | `0x0000c000` / `0x6e000` | default `0x200` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot1_large.bin`: `0x200` / `0x200` / `0x0000c81d` | `ok` |
| `mcuboot_pr2199_move_broken.yaml` | `oss_mcuboot_pr2199_move_broken.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `erased_slot_0x76000.bin` erased `0xff` | `ok` |
| `mcuboot_pr2199_move_fixed.yaml` | `oss_mcuboot_pr2199_move_fixed.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `erased_slot_0x76000.bin` erased `0xff` | `ok` |
| `mcuboot_pr2206_scratch_geom_broken.yaml` | `oss_mcuboot_pr2206_scratch_geom_broken.elf` | `0x08008000` / `0x18000` | `0x08008000` / `0x18000` | default `0x200` | `zephyr_slot1_scratch_geom_pr2206.bin`: `0x200` / `0x200` / `0x08009131` | `zephyr_head_scratch_stm32f4_pr2206_slot0.bin`: `0x200` / `0x200` / `0x08009131` | `ok` |
| `mcuboot_pr2206_scratch_geom_fixed.yaml` | `oss_mcuboot_pr2206_scratch_geom_fixed.elf` | `0x08008000` / `0x18000` | `0x08008000` / `0x18000` | default `0x200` | `zephyr_slot1_scratch_geom_pr2206.bin`: `0x200` / `0x200` / `0x08009131` | `zephyr_head_scratch_stm32f4_pr2206_slot0.bin`: `0x200` / `0x200` / `0x08009131` | `ok` |
| `mcuboot_pr2214_offset_broken.yaml` | `oss_mcuboot_pr2214_offset_nrf52_broken.elf` | `0x0000c000` / `0x75000` | `0x0000c000` / `0x75000` | default `0x200` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot1_pr2214_swap_0x74000_offsetslot.bin` at `0x1000`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_pr2214_offset_fixed.yaml` | `oss_mcuboot_pr2214_offset_nrf52_fixed.elf` | `0x0000c000` / `0x75000` | `0x0000c000` / `0x75000` | default `0x200` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot1_pr2214_swap_0x74000_offsetslot.bin` at `0x1000`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_pr2214_offset_geom_broken.yaml` | `oss_mcuboot_pr2214_offset_geom_broken.elf` | `0x08008000` / `0x18000` | `0x08008000` / `0x18000` | default `0x200` | `zephyr_head_scratch_stm32f4_pr2206_slot0.bin`: `0x200` / `0x200` / `0x08009131` | `zephyr_slot1_offset_geom_full_offsetslot.bin` at `0x4000`: `0x200` / `0x200` / `0x08009131` | `ok` |
| `mcuboot_pr2214_offset_geom_fixed.yaml` | `oss_mcuboot_pr2214_offset_geom_fixed.elf` | `0x08008000` / `0x18000` | `0x08008000` / `0x18000` | default `0x200` | `zephyr_head_scratch_stm32f4_pr2206_slot0.bin`: `0x200` / `0x200` / `0x08009131` | `zephyr_slot1_offset_geom_full_offsetslot.bin` at `0x4000`: `0x200` / `0x200` / `0x08009131` | `ok` |
| `mcuboot_pr3011_move_broken.yaml` | `oss_mcuboot_pr3011_move_broken.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_pr3011_move_broken_state_search.yaml` | `oss_mcuboot_pr3011_move_broken.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_pr3011_move_fixed.yaml` | `oss_mcuboot_pr3011_move_fixed.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_pr3011_move_fixed_state_search.yaml` | `oss_mcuboot_pr3011_move_fixed.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_pr3011_offset_broken.yaml` | `oss_mcuboot_pr3011_offset_broken.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_pr3011_offset_6k_slot1.bin`: `0x200` / `0x200` / `0x0000c401` | `zephyr_pr3011_offset_6k_slot0.bin`: `0x200` / `0x200` / `0x0000c401` | `ok` |
| `mcuboot_pr3011_offset_fixed.yaml` | `oss_mcuboot_pr3011_offset_fixed.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_pr3011_offset_6k_slot1.bin`: `0x200` / `0x200` / `0x0000c401` | `zephyr_pr3011_offset_6k_slot0.bin`: `0x200` / `0x200` / `0x0000c401` | `ok` |
| `mcuboot_scratch_fixed.yaml` | `oss_mcuboot_scratch_fixed.elf` | `0x0000c000` / `0x6e000` | `0x0000c000` / `0x6e000` | default `0x200` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot1_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_scratch_fixed_discovery.yaml` | `oss_mcuboot_scratch_fixed.elf` | `0x0000c000` / `0x6e000` | `0x0000c000` / `0x6e000` | default `0x200` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot1_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `mcuboot_stm32f4_upgrade.yaml` | `oss_mcuboot_stm32f4.elf` | `0x08020000` / `0x60000` | `0x08020000` / `0x60000` | default `0x200` | `zephyr_stm32f4_slot1.bin`: `0x200` / `0x200` / `0x0802110d` | `zephyr_stm32f4_slot0.bin`: `0x200` / `0x200` / `0x0802110d` | `ok` |
| `mcuboot_swap_current.yaml` | `oss_mcuboot_mcuboot_swap_current_guard.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_slot1_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_slot0_padded.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |
| `resilient_instruction_skip_severity.yaml` | `oss_mcuboot_head_move_nrf52.elf` | `0x0000c000` / `0x76000` | `0x0000c000` / `0x76000` | default `0x200` | `zephyr_head_move_nrf52_slot1.bin`: `0x200` / `0x200` / `0x0000d1e5` | `zephyr_head_move_nrf52_slot0.bin`: `0x200` / `0x200` / `0x0000d1e5` | `ok` |

## Commands to re-verify

Verify every tracked MCUboot ELF against its recorded commit and expected `boot_swap_tables` bytes:

```bash
python3 scripts/check_mcuboot_swap_tables.py
```

Run the unit test suite covering the swap-table checker and bootstrap script:

```bash
python3 -m pytest -q tests/test_check_mcuboot_swap_tables.py tests/test_bootstrap_mcuboot_matrix_assets.py
```

Rebuild the three restored ELFs from `third_party/zephyr_ws`:

```bash
MCUBOOT_BOOTSTRAP_SCOPE=swaptable bash scripts/bootstrap_mcuboot_matrix_assets.sh
```

Re-run the four quick profile audits in Docker Renode:

```bash
for name in mcuboot_pr2199_move_broken mcuboot_pr2199_move_fixed mcuboot_offset_upgrade mcuboot_offset_revert; do
    python3 scripts/audit_bootloader.py \
        --profile "profiles/${name}.yaml" \
        --renode-test docker://tardigrade-oss-validation:latest \
        --quick --workers 2 --no-assert-verdict \
        --output "results/swaptable/${name}_quick.json"
done
```

Verify all 37 tracked MCUboot application `.bin` images under `results/oss_validation/assets/` against their family signing keys, `SHA256` TLVs, and allowlist rules:

```bash
python3 scripts/check_mcuboot_images.py
```

Cross-check all 96 MCUboot profiles against their bootloader ELF `slot0_partition` addresses, application image header sizes `ih_hdr_size`, vector table offsets, and reset vectors:

```bash
python3 scripts/check_mcuboot_images.py --check-profiles --report-only
```

Run the unit test suite for `scripts/check_mcuboot_images.py`:

```bash
python3 -m pytest -q tests/test_check_mcuboot_images.py
```

#!/usr/bin/env python3
"""The image hash covers what the profile's image occupies, in every evaluator."""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "scripts" / "run_runtime_fault_sweep.py"
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

import export_repro  # noqa: E402
import profile_loader  # noqa: E402
from audit_report import categorize_failure, summarize_runtime_sweep  # noqa: E402
from profile_loader import ProfileError, load_profile  # noqa: E402
from sweep import _build_mcuboot_state_slot_config  # noqa: E402
from test_post_reset_success_window import _build_integrated_harness  # noqa: E402


SLOT_BASE = 0x10100000
SLOT_SIZE = 0x6000
MRAM_PLATFORM = "platforms/cortex_m0_self_update.repl"
PAGED_PLATFORM = "platforms/cortex_m4_flash_fast.repl"


def test_per_address_annotation_uses_last_modeled_sector(tmp_path):
    from audit_report import categorize_failure
    from test_calibration_coverage import per_address_profile
    profile = per_address_profile(tmp_path)
    row = json.loads((ROOT / "tests/fixtures/report_formats_mram.json").read_text())["runtime_sweep_results"][1]
    row["fault_address"] = "0x08008004"
    assert categorize_failure(row, 2, profile)["region"] == "exec_data"
    row["fault_address"] = "0x08010004"
    assert categorize_failure(row, 2, profile)["region"] == "exec_trailer"

def _raw_image(length: int, seed: int) -> bytes:
    body = bytearray((seed + index * 7) % 251 + 1 for index in range(length))
    struct.pack_into("<II", body, 0, 0x20001000, SLOT_BASE + 0x81)
    return bytes(body)


def _mcuboot_image(img_size: int = 0x400, tlv_size: int = 0x28) -> bytes:
    header = bytearray(0x20)
    struct.pack_into("<I", header, 0, 0x96F3B83D)
    struct.pack_into("<HHI", header, 8, 0x20, 0, img_size)
    tlv = struct.pack("<HH", 0x6907, tlv_size) + b"\x5a" * (tlv_size - 4)
    return bytes(header) + b"\xa5" * img_size + tlv


def _profile(
    tmp_path: Path,
    *,
    exec_image: bytes,
    staging_image: bytes,
    backend: str = "mram",
    slot_size: int = SLOT_SIZE,
    page_size: int | None = None,
    extent: str | None = None,
):
    (tmp_path / "old.bin").write_bytes(exec_image)
    (tmp_path / "new.bin").write_bytes(staging_image)
    lines = [
        "schema_version: 1",
        "name: image_hash_extent",
        "platform: {}".format(MRAM_PLATFORM if backend == "mram" else PAGED_PLATFORM),
        "flash_backend: {}".format("mramTracker" if backend == "mram" else backend),
        "bootloader:",
        "  elf: examples/vulnerable_ota/firmware.elf",
        "  entry: 0x00000000",
        "memory:",
        "  sram: { start: 0x20000000, end: 0x20002000 }",
        "  write_granularity: 16",
    ]
    if page_size is not None:
        lines.append("  page_size: 0x{:X}".format(page_size))
    lines += [
        "  slots:",
        "    exec: {{ base: 0x{:X}, size: 0x{:X} }}".format(SLOT_BASE, slot_size),
        "    staging: {{ base: 0x{:X}, size: 0x{:X} }}".format(SLOT_BASE + slot_size, slot_size),
        "images:",
        "  exec: old.bin",
        "  staging: new.bin",
        "success_criteria:",
        "  pc_in_slot: exec",
        "  image_hash: true",
        "  image_hash_slot: exec",
        "  allowed_images: [exec, staging]",
    ]
    if extent is not None:
        lines.append("  image_hash_extent: {}".format(extent))
    lines += ["fault_sweep:", "  mode: runtime", "  evaluation_mode: execute", ""]
    path = tmp_path / "profile.yaml"
    path.write_text("\n".join(lines), encoding="utf-8")
    return load_profile(path, strict=True, repo_root=ROOT)


def _runtime_functions(*names: str, namespace: dict) -> dict:
    names = (set(names) - {"erase_geometry_at"}) | {"effective_page_size"}
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    selected = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in set(names)
    ]
    assert {node.name for node in selected} == set(names)
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"), namespace, namespace)
    from test_runtime_fault_sweep_loader import bind_runtime_geometry
    return bind_runtime_geometry(namespace)


def _runtime_hasher(flash: bytearray, extents_var: str, *, backend=None, slot_size: int = SLOT_SIZE) -> dict:
    """The in-emulator hash functions, fed the robot variable the loader emits."""
    ns = _runtime_functions(
        "parse_image_hash_extents",
        "resolve_slot_hash_extent",
        "compute_slot_hash",
        "slot_hash_extent_evidence",
        namespace={
            "slot_ranges": {"exec": (SLOT_BASE, SLOT_BASE + slot_size)},
            "read_flash_bytes": lambda addr, size: bytes(
                flash[addr - SLOT_BASE: addr - SLOT_BASE + size]
            ),
            "postmortem_layout": {"erase_regions": [], "partitions": []},
            "backend": backend or {"kind": "mram", "data": SimpleNamespace(WordSize=4)},
            "log": lambda _msg: None,
        },
    )
    ns["image_hash_extents"] = ns["parse_image_hash_extents"](extents_var)
    return ns


def _reproducer_functions() -> dict:
    """`_resolve_slot_hash_extent` exactly as written into an exported bundle."""
    tree = ast.parse(export_repro._render_reproduce_recovery_py())
    wanted = {"EraseRegions", "prepare_erase_regions", "_read_nvm_bytes", "_resolve_slot_hash_extent", "erase_geometry_at"}
    selected = [
        node for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in wanted
    ]
    assert {node.name for node in selected} == wanted
    namespace = {"struct": struct, "bisect_right": __import__("bisect").bisect_right}
    exec(compile(ast.Module(body=selected, type_ignores=[]), "reproduce_recovery.py", "exec"), namespace, namespace)
    return namespace


class _Bus:
    def __init__(self, flash: bytes) -> None:
        self.flash = flash

    def ReadBytes(self, address: int, count: int):
        return self.flash[address - SLOT_BASE: address - SLOT_BASE + count]


def _state_evaluator():
    path = ROOT / "targets" / "mcuboot" / "state_evaluator.py"
    spec = importlib.util.spec_from_file_location("image_hash_extent_state_evaluator", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _extents_var(profile) -> str:
    rv = [item for item in profile.robot_vars(ROOT) if item.startswith("IMAGE_HASH_EXTENTS:")]
    assert len(rv) == 1, rv
    return rv[0].split(":", 1)[1]


def _all_evaluator_digests(profile, flash: bytes, slot_size: int = SLOT_SIZE) -> dict[str, tuple]:
    """`{evaluator: (sha256, extent, source)}` for the exec slot content `flash`."""
    criteria = profile._success_criteria_runtime_dict(
        ROOT, profile.success_criteria, profile.images
    )
    raw_extents = criteria["image_hash_extents"]
    out: dict[str, tuple] = {}

    ns = _runtime_hasher(bytearray(flash), _extents_var(profile), slot_size=slot_size)
    digest = ns["compute_slot_hash"]("exec")
    out["runtime"] = (digest, *ns["slot_hash_extent_evidence"]("exec", digest))

    evaluator = _state_evaluator()
    slot_config = _build_mcuboot_state_slot_config(profile, ROOT)
    raw_extent = evaluator._slot_raw_extent(slot_config, "exec")
    extent, source = evaluator.resolve_slot_hash_extent(
        flash, slot_size=slot_size, slot_base=SLOT_BASE, raw_extent=raw_extent
    )
    out["state_evaluator"] = (
        evaluator._hash_slot_bytes(
            flash, slot_size=slot_size, slot_base=SLOT_BASE,
            pad_byte=slot_config["pad_byte"], raw_extent=raw_extent,
        ),
        extent,
        source,
    )

    repro = _reproducer_functions()
    extent, source = repro["_resolve_slot_hash_extent"](
        _Bus(flash), None, "mram", SLOT_BASE, SLOT_BASE, slot_size, [], 4096,
        raw_extents.get("exec"),
    )
    out["reproducer"] = (hashlib.sha256(flash[:extent]).hexdigest(), extent, source)

    extent, source = profile._resolve_slot_hash_extent(ROOT, flash, slot_name="exec")
    out["loader"] = (hashlib.sha256(flash[:extent]).hexdigest(), extent, source)
    return out


@pytest.mark.parametrize(
    "backend, page_size",
    [("mram", None), ("faultFlash", None), ("faultFlash", 0x1000), ("mram", 0x1000)],
)




@pytest.mark.parametrize("damaged_offset", [SLOT_SIZE - 4096, SLOT_SIZE - 2048, SLOT_SIZE - 1])


def test_slot_filling_raw_image_damaged_in_last_4k_is_not_a_match(
    tmp_path: Path, backend: str, page_size: int | None, damaged_offset: int
) -> None:
    old = _raw_image(SLOT_SIZE, 3)
    new = _raw_image(SLOT_SIZE, 91)
    profile = _profile(
        tmp_path, exec_image=old, staging_image=new, backend=backend, page_size=page_size
    )
    criteria = profile._success_criteria_runtime_dict(
        ROOT, profile.success_criteria, profile.images
    )
    known = {entry["sha256"]: entry["name"] for entry in criteria["allowed_image_hashes"]}
    assert known == {
        hashlib.sha256(old).hexdigest(): "exec",
        hashlib.sha256(new).hexdigest(): "staging",
    }
    assert criteria["image_hash_extents"]["exec"] == {"extent": SLOT_SIZE, "source": "image_size"}

    intact = _all_evaluator_digests(profile, new)
    assert {known.get(value[0]) for value in intact.values()} == {"staging"}, intact

    damaged = bytearray(new)
    damaged[damaged_offset] ^= 0x40
    observed = _all_evaluator_digests(profile, bytes(damaged))
    for name, (digest, extent, source) in observed.items():
        assert digest not in known, (name, "damaged image reported as " + known.get(digest, ""))
        assert (extent, source) == (SLOT_SIZE, "image_size"), name


def test_damaged_slot_filling_image_is_wrong_image_and_result_carries_extent(tmp_path: Path) -> None:
    old = _raw_image(SLOT_SIZE, 3)
    new = _raw_image(SLOT_SIZE, 91)
    profile = _profile(tmp_path, exec_image=old, staging_image=new)
    criteria = profile._success_criteria_runtime_dict(
        ROOT, profile.success_criteria, profile.images
    )
    flash = bytearray(new)

    def harness():
        ns, _state, _machine, _cpu = _build_integrated_harness(
            memory_specs=[], mem_values={}, image_hash_ref={"digest": ""}, step_fn=lambda *_: None
        )
        ns.update(
            slot_ranges={"exec": (SLOT_BASE, SLOT_BASE + SLOT_SIZE)},
            allowed_image_hashes=criteria["allowed_image_hashes"],
            image_exec_sha256=criteria["image_exec_sha256"],
            image_staging_sha256=criteria["image_staging_sha256"],
            read_flash_bytes=lambda addr, size: bytes(
                flash[addr - SLOT_BASE: addr - SLOT_BASE + size]
            ),
            postmortem_layout={"erase_regions": [], "partitions": []},
            backend={"kind": "mram", "data": SimpleNamespace(WordSize=4)},
        )
        _runtime_functions(
            "parse_image_hash_extents",
            "resolve_slot_hash_extent",
            "compute_slot_hash",
            "slot_hash_extent_evidence",
            "_match_configured_image_hash",
            namespace=ns,
        )
        ns["image_hash_extents"] = ns["parse_image_hash_extents"](_extents_var(profile))
        return ns

    outcome, slot, signals = harness()["evaluate_boot_outcome"](0, SLOT_BASE + 0x50)
    assert (outcome, slot) == ("success", "exec")
    assert signals["matched_image"] == "staging"
    assert signals["image_hash_actual"] == hashlib.sha256(new).hexdigest()
    assert signals["image_hash_extent"] == SLOT_SIZE
    assert signals["image_hash_extent_source"] == "image_size"

    flash[SLOT_SIZE - 100] ^= 0x01
    outcome, slot, signals = harness()["evaluate_boot_outcome"](0, SLOT_BASE + 0x50)
    assert outcome == "wrong_image"
    assert "matched_image" not in signals
    assert signals["image_hash_extent"] == SLOT_SIZE
    assert signals["image_hash_extent_source"] == "image_size"


def test_report_carries_extent_for_control_and_failing_point(tmp_path: Path) -> None:
    profile = _profile(
        tmp_path, exec_image=_raw_image(SLOT_SIZE, 3), staging_image=_raw_image(SLOT_SIZE, 91)
    )
    evidence = {
        "image_hash_actual": "ab" * 32,
        "image_hash_slot": "exec",
        "image_hash_extent": SLOT_SIZE,
        "image_hash_extent_source": "image_size",
    }
    control = {
        "fault_at": -1, "is_control": True, "boot_outcome": "success", "boot_slot": "exec",
        "signals": dict(evidence, matched_image="staging"),
    }
    point = {
        "fault_at": 5, "fault_address": "0x10100010", "boot_outcome": "wrong_image",
        "boot_slot": "exec", "signals": dict(evidence),
    }
    payload = categorize_failure(point, 16, profile)
    for key, value in evidence.items():
        assert payload[key] == value, key

    summary = summarize_runtime_sweep([control, point], 16, profile)
    for key, value in evidence.items():
        assert summary["control"]["signals"][key] == value, key


def test_image_longer_than_its_slot_is_refused(tmp_path: Path) -> None:
    profile = _profile(
        tmp_path,
        exec_image=_raw_image(SLOT_SIZE, 3),
        staging_image=_raw_image(SLOT_SIZE + 0x200, 91),
    )
    for call in (
        lambda: profile.robot_vars(ROOT),
        lambda: profile._compute_image_digests(ROOT, profile.images),
        lambda: _build_mcuboot_state_slot_config(profile, ROOT),
    ):
        with pytest.raises(ProfileError, match=r"images\.staging: 25088 bytes .* do not fit slot 'exec'"):
            call()


def test_image_longer_than_stated_extent_is_refused(tmp_path: Path) -> None:
    profile = _profile(
        tmp_path,
        exec_image=_raw_image(0x3000, 3),
        staging_image=_raw_image(0x5800, 91),
        extent="0x5000",
    )
    with pytest.raises(ProfileError, match=r"images\.staging: content runs to byte 22528 .* covers 20480 bytes"):
        profile.robot_vars(ROOT)

    # Erased padding after the content is not image content.
    padded = _profile(
        tmp_path,
        exec_image=_raw_image(0x3000, 3),
        staging_image=_raw_image(0x4800, 91) + b"\x00" * 0x1000,
        extent="0x5000",
    )
    assert _extents_var(padded).split(",")[0] == "exec=20480:profile"

    with pytest.raises(ProfileError, match="image_hash_extent: 28672 bytes .* exceed slot 'exec'"):
        _profile(
            tmp_path,
            exec_image=_raw_image(0x3000, 3),
            staging_image=_raw_image(0x3000, 91),
            extent="0x7000",
        ).robot_vars(ROOT)


@pytest.mark.parametrize("bad", ["page", "-4", "0", "true"])
def test_image_hash_extent_option_rejects_unknown_values(tmp_path: Path, bad: str) -> None:
    with pytest.raises(
        ProfileError,
        match="image_hash_extent: (expected auto, slot, image or a byte count|byte count must be > 0)",
    ):
        _profile(
            tmp_path, exec_image=_raw_image(64, 3), staging_image=_raw_image(64, 91), extent=bad
        )


@pytest.mark.parametrize(
    "backend, page_size, staging_len, extent_option, expected",
    [
        # No erase geometry: the longest configured image.
        ("mram", None, 0x2345, None, (0x2345, "image_size")),
        ("mram", None, SLOT_SIZE, None, (SLOT_SIZE, "image_size")),
        # Erase geometry known and the image stays out of the last sector:
        # the last sector is reserved as before.
        ("faultFlash", 0x1000, 0x2345, None, (SLOT_SIZE - 0x1000, "last_erase_sector")),
        ("faultFlash", 0x1000, SLOT_SIZE - 0x1000, None, (SLOT_SIZE - 0x1000, "last_erase_sector")),
        # ... and an image with content in the last sector is hashed in full.
        ("faultFlash", 0x1000, SLOT_SIZE - 0x1000 + 1, None, (SLOT_SIZE - 0x1000 + 1, "image_size")),
        ("faultFlash", 0x1000, SLOT_SIZE, None, (SLOT_SIZE, "image_size")),
        # Stated in the profile.
        ("mram", None, 0x2345, "slot", (SLOT_SIZE, "slot")),
        ("faultFlash", 0x1000, 0x2345, "slot", (SLOT_SIZE, "slot")),
        ("faultFlash", 0x1000, 0x2345, "image", (0x2345, "image_size")),
        ("mram", None, 0x2345, "0x3000", (0x3000, "profile")),
    ],
)
def test_every_evaluator_chooses_the_same_extent_and_digest(
    tmp_path: Path, backend, page_size, staging_len, extent_option, expected
) -> None:
    new = _raw_image(staging_len, 91)
    profile = _profile(
        tmp_path,
        exec_image=_raw_image(0x1800, 3),
        staging_image=new,
        backend=backend,
        page_size=page_size,
        extent=extent_option,
    )
    pad = bytes([profile.image_pad_byte(ROOT)])
    expected_digest = profile._success_criteria_runtime_dict(
        ROOT, profile.success_criteria, profile.images
    )["image_staging_sha256"]

    flash = new + pad * (SLOT_SIZE - len(new))
    observed = _all_evaluator_digests(profile, flash)
    assert set(observed) == {"runtime", "state_evaluator", "reproducer", "loader"}
    assert set(observed.values()) == {(expected_digest, *expected)}, observed

    # A slot holding an MCUboot image is hashed over its header and TLV
    # extent by every evaluator, whatever the profile says for raw images.
    mcu = _mcuboot_image()
    mcu_flash = mcu + pad * (SLOT_SIZE - len(mcu))
    observed = _all_evaluator_digests(profile, mcu_flash)
    assert set(observed.values()) == {
        (hashlib.sha256(mcu).hexdigest(), len(mcu), "mcuboot_header")
    }, observed


def test_evaluators_without_a_host_extent_agree_and_cover_the_slot() -> None:
    """With nothing resolved by the host, no evaluator drops a tail silently."""
    flash = _raw_image(SLOT_SIZE, 17)
    results = set()
    ns = _runtime_hasher(bytearray(flash), "")
    results.add(tuple(ns["resolve_slot_hash_extent"](SLOT_BASE, SLOT_SIZE)))
    results.add(
        tuple(_state_evaluator().resolve_slot_hash_extent(flash, slot_size=SLOT_SIZE, slot_base=SLOT_BASE))
    )
    results.add(
        tuple(
            _reproducer_functions()["_resolve_slot_hash_extent"](
                _Bus(flash), None, "mram", SLOT_BASE, SLOT_BASE, SLOT_SIZE, [], 0
            )
        )
    )
    results.add(tuple(profile_loader.resolve_slot_hash_extent(flash, SLOT_SIZE, slot_base=SLOT_BASE)))
    assert results == {(SLOT_SIZE, "slot")}

    regions = [{"base": SLOT_BASE, "size": SLOT_SIZE, "sector_size": 0x2000}]
    results = set()
    results.add(tuple(ns["resolve_slot_hash_extent"](SLOT_BASE, SLOT_SIZE, erase_regions=regions)))
    results.add(
        tuple(
            _state_evaluator().resolve_slot_hash_extent(
                flash, slot_size=SLOT_SIZE, slot_base=SLOT_BASE, erase_regions=regions
            )
        )
    )
    results.add(
        tuple(
            _reproducer_functions()["_resolve_slot_hash_extent"](
                _Bus(flash), None, "mram", SLOT_BASE, SLOT_BASE, SLOT_SIZE, regions, 0
            )
        )
    )
    results.add(
        tuple(
            profile_loader.resolve_slot_hash_extent(
                flash, SLOT_SIZE, slot_base=SLOT_BASE, erase_regions=regions
            )
        )
    )
    assert results == {(SLOT_SIZE - 0x2000, "last_erase_sector")}


def test_phase_criteria_and_reproducer_config_carry_the_extents(tmp_path: Path) -> None:
    profile = _profile(
        tmp_path, exec_image=_raw_image(0x1800, 3), staging_image=_raw_image(SLOT_SIZE, 91)
    )
    criteria = profile._success_criteria_runtime_dict(
        ROOT, profile.success_criteria, profile.images
    )
    assert criteria["image_hash_extents"] == {
        "exec": {"extent": SLOT_SIZE, "source": "image_size"},
        "staging": {"extent": SLOT_SIZE, "source": "image_size"},
    }
    ns = _runtime_hasher(bytearray(SLOT_SIZE), "")
    assert ns["parse_image_hash_extents"](criteria["image_hash_extents"]) == ns[
        "parse_image_hash_extents"
    ](_extents_var(profile)) == {
        "exec": (SLOT_SIZE, "image_size"),
        "staging": (SLOT_SIZE, "image_size"),
    }

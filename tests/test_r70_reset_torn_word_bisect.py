# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for round 70 items 442, 443, and 444."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from fault_plan import assign_operation_cut_modes  # noqa: E402
import record_recovery_trial as oracle  # noqa: E402
from tardigrade import verdict_bisect  # noqa: E402


# ---------------------------------------------------------------------------
# Item 442: reset_mode: cold vs warm docs + prepare_cold_reset slow backend
# ---------------------------------------------------------------------------


def test_item_442_reset_mode_docs_and_schema_describe_actual_behavior() -> None:
    doc = (ROOT / "docs" / "writing-profiles.md").read_text(encoding="utf-8")
    section = doc.split("### Reset mode", 1)[1].split("### ", 1)[0]
    assert "Both modes run `machine Reset` and clear the declared `volatile_regions`" in section
    assert "`cold` also saves and restores the NVM contents around the reset." in section
    assert "Neither tears down or recreates peripherals." in section
    assert "retained_regions" in section
    assert "models a full power cycle where volatile state (SRAM, peripheral registers) is lost" not in section

    # Generated reference table matches updated schema wording.
    assert "Both run `machine Reset` and clear `volatile_regions` without recreating peripherals" in doc


def test_item_442_prepare_cold_reset_reads_slow_backend_via_nvm() -> None:
    src = (SCRIPTS / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    node = next(
        n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "prepare_cold_reset"
    )
    segment = ast.get_source_segment(src, node)
    assert segment is not None

    events = []

    class _FakeNvm:
        Size = 4

        def __init__(self) -> None:
            self.data = bytearray(b"\xAA\xBB\xCC\xDD")

        def ReadBytes(self, offset: int, count: int) -> bytes:
            events.append(("read", offset, count))
            return bytes(self.data[offset : offset + count])

        def WriteBytes(self, offset: int, buf: bytes, start: int, count: int) -> None:
            events.append(("write", offset, bytes(buf[start : start + count])))
            self.data[offset : offset + count] = buf[start : start + count]

    class _FakeSlowData:
        def __init__(self) -> None:
            self.Nvm = _FakeNvm()

    ns: dict = {
        "backend": {"kind": "slow", "data": _FakeSlowData()},
        "_machine_reset": lambda apply_tracking_gate=True: events.append(
            ("reset", apply_tracking_gate)
        ),
    }
    exec(segment, ns)
    ns["prepare_cold_reset"](apply_tracking_gate=False)
    assert events == [
        ("read", 0, 4),
        ("reset", False),
        ("write", 0, b"\xAA\xBB\xCC\xDD"),
    ]


# ---------------------------------------------------------------------------
# Item 443: Plan-wide torn-word schedule + bisect trial mode pinning
# ---------------------------------------------------------------------------


def test_item_443_plan_schedule_depends_on_planned_cuts_and_docs_match() -> None:
    choices = [("untouched", 1), ("corrupted", 1), ("erased", 1)]
    full_plan = [(i, "w") for i in range(10)]
    narrower_plan = [(i, "w") for i in range(1, 10)]

    full_modes = dict(zip(full_plan, assign_operation_cut_modes(full_plan, choices=choices, seed=0)))
    narrower_modes = dict(zip(narrower_plan, assign_operation_cut_modes(narrower_plan, choices=choices, seed=0)))
    assert full_modes[(5, "w")] != narrower_modes[(5, "w")]

    how_doc = (ROOT / "docs" / "how-it-works.md").read_text(encoding="utf-8")
    assert "concrete plan spreads each operation kind's cuts across the listed modes by weight, interleaved" in how_doc
    assert "so a cut's mode depends on the plan" in how_doc
    assert "each point then draws its own from a seeded generator keyed on the fault index" not in how_doc

    wp_doc = (ROOT / "docs" / "writing-profiles.md").read_text(encoding="utf-8")
    assert "a concrete plan spreads each operation kind's cuts across the listed modes by positive integer weight, interleaved" in wp_doc


def test_item_443_bisect_trial_pins_recorded_torn_word_mode_into_override_map(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profile = tmp_path / "profile_list_modes.yaml"
    profile.write_text(
        yaml.safe_dump(
            {
                "name": "list_modes",
                "platform": "platforms/example.repl",
                "bootloader": {"elf": "firmware.elf", "entry": 0},
                "images": {"exec": "exec.bin"},
                "fault_sweep": {
                    "mode": "runtime",
                    "evaluation_mode": "execute",
                    "mram_torn_word": ["untouched", "corrupted", "erased"],
                    "mram_torn_word_seed": 0,
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "firmware.elf").write_bytes(b"elf")
    (tmp_path / "exec.bin").write_bytes(b"img")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BISECT_RESULT", str(tmp_path / "trial-result.json"))

    # Campaign report recorded write 5 failing under mode "corrupted".
    campaign_report = tmp_path / "campaign.json"
    campaign_report.write_text(
        json.dumps(
            {
                "runtime_sweep_results": [
                    {
                        "fault_at": 5,
                        "fault_type": "w",
                        "fault_injected": True,
                        "mram_torn_word": "corrupted",
                        "fault_address": "0x10100040",
                        "boot_outcome": "hard_fault",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    extracted_mode, extracted_identity = verdict_bisect._extract_report_point_metadata(
        campaign_report, "w5"
    )
    assert extracted_mode == "corrupted"
    assert extracted_identity == {"fault_address": "0x10100040"}

    seen_profile: dict = {}

    def fake_audit(command, *, check):
        assert check
        args = lambda flag: command[command.index(flag) + 1]
        seen_profile.clear()
        seen_profile.update(yaml.safe_load(Path(args("--profile")).read_text(encoding="utf-8")))
        assert (args("--fault-start"), args("--fault-end")) == ("5", "6")
        row = {
            "fault_at": 5,
            "fault_type": "w",
            "fault_injected": True,
            "mram_torn_word": "corrupted",
            "fault_address": "0x10100040",
            "boot_outcome": "hard_fault",
        }
        Path(args("--output")).write_text(json.dumps({"runtime_sweep_results": [row]}), encoding="utf-8")

    monkeypatch.setattr(oracle.subprocess, "run", fake_audit)
    res = oracle.measure(profile, "w5", torn_word_mode=extracted_mode)
    assert res["verdict"] == "fail"
    assert seen_profile["fault_sweep"]["mram_torn_word_overrides"] == {"w[5]": "corrupted"}

    # If the observed row did not execute under the pinned mode, fail closed.
    def wrong_mode_audit(command, *, check):
        args = lambda flag: command[command.index(flag) + 1]
        row = {
            "fault_at": 5,
            "fault_type": "w",
            "fault_injected": True,
            "mram_torn_word": "untouched",
            "boot_outcome": "success",
        }
        Path(args("--output")).write_text(json.dumps({"runtime_sweep_results": [row]}), encoding="utf-8")

    monkeypatch.setattr(oracle.subprocess, "run", wrong_mode_audit)
    with pytest.raises(ValueError, match="did not match pinned mode"):
        oracle.measure(profile, "w5", torn_word_mode="corrupted")


# ---------------------------------------------------------------------------
# Item 444: Key-based bisect resolution + moved-point warning for raw indices
# ---------------------------------------------------------------------------


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def test_item_444_key_based_bisect_resolves_shifted_write_and_raw_index_warns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two revisions where rev 1 inserts a write before the target:
    - Key-based point resolves w1 in rev 0 and w2 in rev 1 (same write, point_moved=True).
    - Raw index w1 in rev 1 hits the inserted write, emitting a moved-point warning in report.json.
    """
    profile = tmp_path / "profile.yaml"
    profile.write_text(
        yaml.safe_dump(
            {
                "name": "shifted_write",
                "platform": "platforms/example.repl",
                "bootloader": {"elf": "firmware.elf", "entry": 0},
                "memory": {"slots": {"exec": {"base": 0x10100000, "size": 0x1000}}},
                "images": {"exec": "exec.bin"},
                "fault_sweep": {"mode": "runtime", "evaluation_mode": "execute"},
            }
        ),
        encoding="utf-8",
    )

    target_key = {
        "kind": "write",
        "function": "commit_record",
        "call_chain": ["update_main"],
        "target": {"range": "exec", "offset": 0x40},
        "occurrence": 1,
        "index_hint": 1,
    }

    # Part A: direct record_recovery_trial.measure() with point_keys across two synthetic revisions.
    rev0_ops = [
        {"kind": "write", "operation_index": 0, "offset": 0x00, "function": "write_hdr", "call_chain": ["update_main"]},
        {"kind": "write", "operation_index": 1, "offset": 0x40, "function": "commit_record", "call_chain": ["update_main"]},
    ]
    rev1_ops = [
        {"kind": "write", "operation_index": 0, "offset": 0x00, "function": "write_hdr", "call_chain": ["update_main"]},
        {"kind": "write", "operation_index": 1, "offset": 0x20, "function": "write_extra", "call_chain": ["update_main"]},
        {"kind": "write", "operation_index": 2, "offset": 0x40, "function": "commit_record", "call_chain": ["update_main"]},
    ]

    for rev_name, ops, expected_idx, expected_moved, expected_outcome in (
        ("rev0", rev0_ops, 1, False, "success"),
        ("rev1", rev1_ops, 2, True, "hard_fault"),
    ):
        work = tmp_path / rev_name
        work.mkdir()
        (work / "firmware.elf").write_bytes(b"elf")
        (work / "exec.bin").write_bytes(b"img")
        monkeypatch.chdir(work)
        monkeypatch.setenv("BISECT_RESULT", str(work / "result.json"))

        seen_slices = []

        def fake_audit(command, *, check, _ops=ops, _outcome=expected_outcome):
            args = lambda flag: command[command.index(flag) + 1]
            start = int(args("--fault-start"))
            end = int(args("--fault-end"))
            out = Path(args("--output"))
            if start == end:
                out.write_text(json.dumps({"calibration_operations": _ops}), encoding="utf-8")
                return
            seen_slices.append((start, end))
            op_entry = next(o for o in _ops if o["operation_index"] == start)
            row = {
                "fault_at": start,
                "fault_type": "w",
                "fault_injected": True,
                "fault_address": hex(0x10100000 + op_entry["offset"]),
                "function": op_entry["function"],
                "call_chain": op_entry["call_chain"],
                "boot_outcome": _outcome,
            }
            out.write_text(json.dumps({"runtime_sweep_results": [row]}), encoding="utf-8")

        with monkeypatch.context() as mp:
            mp.setattr(oracle.subprocess, "run", fake_audit)
            res = oracle.measure(profile, "w1", point_keys=[target_key])
        assert seen_slices == [(expected_idx, expected_idx + 1)]
        assert res["resolved_point"] == f"w{expected_idx}"
        assert res["key_resolution"] == "exact"
        assert bool(res.get("point_moved")) is expected_moved
        assert res["verdict"] == ("fail" if expected_outcome != "success" else "pass")

    # Part B: end-to-end verdict_bisect Git history with raw index w1 -> moved-point warning in report.json.
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.invalid")

    commits = []
    revisions = [
        {"verdict": "pass", "addr": "0x10100040", "fn": "commit_record"},
        {"verdict": "fail", "addr": "0x10100020", "fn": "write_extra"},
    ]
    for idx, spec in enumerate(revisions):
        (repo / "rev.json").write_text(json.dumps(spec), encoding="utf-8")
        _git(repo, "add", "rev.json")
        _git(repo, "commit", "-qm", f"rev {idx}")
        commits.append(_git(repo, "rev-parse", "HEAD"))

    driver = tmp_path / "raw-driver.py"
    driver.write_text(
        f"#!{sys.executable}\n"
        "import json, os\nfrom pathlib import Path\n"
        "spec = json.loads(Path('rev.json').read_text())\n"
        "payload = {'verdict': spec['verdict'], 'cut_identity': {'fault_address': spec['addr'], 'function': spec['fn']}}\n"
        "Path(os.environ['BISECT_RESULT']).write_text(json.dumps(payload))\n",
        encoding="utf-8",
    )
    driver.chmod(0o755)

    state_dir = tmp_path / "bisect-raw"
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/verdict_bisect.py"),
            "--repo",
            str(repo),
            "--good",
            commits[0],
            "--bad",
            commits[1],
            "--build",
            'cp rev.json "$BISECT_OUT/rev.json"',
            "--profile",
            str(profile),
            "--point",
            "w1",
            "--repeat",
            "1",
            "--trial",
            str(driver),
            "--state-dir",
            str(state_dir),
            "--timeout",
            "10",
        ],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    report_data = json.loads((state_dir / "report.json").read_text(encoding="utf-8"))
    assert report_data["point_moved"] is True
    assert any(item["commit"] == commits[1] for item in report_data["point_moved_commits"])
    assert any("point_moved" in w and "fault_address" in w for w in report_data["warnings"])
    step1 = next(s for s in report_data["steps"] if s["commit"] == commits[1])
    assert step1["point_moved"] is True

    # Part C: end-to-end verdict_bisect with --keys passes BISECT_POINT_KEYS and reports point_moved.
    key_driver = tmp_path / "key-driver.py"
    key_driver.write_text(
        f"#!{sys.executable}\n"
        "import json, os\nfrom pathlib import Path\n"
        "keys = json.loads(os.environ['BISECT_POINT_KEYS'])\n"
        "assert len(keys) == 1 and keys[0]['function'] == 'commit_record'\n"
        "spec = json.loads(Path('rev.json').read_text())\n"
        "moved = spec['verdict'] == 'fail'\n"
        "payload = {'verdict': spec['verdict'], 'resolved_point': 'w2' if moved else 'w1', 'recorded_point': 'w1', 'key_resolution': 'exact', 'point_moved': moved}\n"
        "Path(os.environ['BISECT_RESULT']).write_text(json.dumps(payload))\n",
        encoding="utf-8",
    )
    key_driver.chmod(0o755)
    state_dir_key = tmp_path / "bisect-key"
    proc_key = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/verdict_bisect.py"),
            "--repo",
            str(repo),
            "--good",
            commits[0],
            "--bad",
            commits[1],
            "--build",
            'cp rev.json "$BISECT_OUT/rev.json"',
            "--profile",
            str(profile),
            "--keys",
            json.dumps(target_key),
            "--repeat",
            "1",
            "--trial",
            str(key_driver),
            "--state-dir",
            str(state_dir_key),
            "--timeout",
            "10",
        ],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=30,
    )
    assert proc_key.returncode == 0, proc_key.stderr
    key_report = json.loads((state_dir_key / "report.json").read_text(encoding="utf-8"))
    assert key_report["point_moved"] is True
    step1_key = next(s for s in key_report["steps"] if s["commit"] == commits[1])
    assert step1_key["resolved_point"] == "w2"
    assert step1_key["point_moved"] is True

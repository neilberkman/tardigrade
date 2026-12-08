# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Documentation coverage assertions for Item 170 memory sizing and report fields."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_performance_tuning_documents_memory_per_worker_auto_cap_and_report_fields() -> None:
    text = (ROOT / "docs/performance-tuning.md").read_text(encoding="utf-8")
    for required in (
        "## Memory per worker and `workers: auto`",
        "memory.max",
        "0.85",
        "memory.peak",
        "oom_kill",
        "worker_oom_kill",
        "memory.run_peak_rss_bytes",
        "memory.worker_peak_rss_bytes",
        "memory.max_worker_peak_rss_bytes",
        "memory.cgroup_memory_peak_bytes",
        "calibration.peak_rss_bytes",
        "execution.worker_sizing",
    ):
        assert required in text, f"missing {required!r} in docs/performance-tuning.md"


def test_writing_profiles_documents_workers_auto() -> None:
    text = (ROOT / "docs/writing-profiles.md").read_text(encoding="utf-8")
    for required in (
        "workers: auto",
        "memory.max",
        "worker_oom_kill",
        "performance-tuning.md#memory-per-worker-and-workers-auto",
    ):
        assert required in text, f"missing {required!r} in docs/writing-profiles.md"

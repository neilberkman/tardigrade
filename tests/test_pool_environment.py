# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Parallel-sweep pool workers run with the caller's current environment."""

from __future__ import annotations

import multiprocessing
import os
import sys
import uuid
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import sweep  # noqa: E402

MARKER = "TARDIGRADE_POOL_ENV_MARKER"


@pytest.mark.skipif(
    "forkserver" not in multiprocessing.get_all_start_methods(),
    reason="forkserver start method is not available on this platform",
)
def test_forkserver_workers_see_environment_set_after_an_earlier_pool(monkeypatch) -> None:
    # A forkserver keeps the environment it started with; the sweep initializer
    # must pass each worker the caller's current environment.
    context = multiprocessing.get_context("forkserver")
    with ProcessPoolExecutor(max_workers=1, mp_context=context) as pool:
        pool.submit(os.getpid).result()

    value = "set-after-start-{}".format(uuid.uuid4().hex)
    monkeypatch.setenv(MARKER, value)
    with ProcessPoolExecutor(max_workers=1, mp_context=context) as pool:
        stale = pool.submit(os.getenv, MARKER).result()
    with ProcessPoolExecutor(
        max_workers=1,
        mp_context=context,
        initializer=sweep._inherit_environment,
        initargs=(dict(os.environ),),
    ) as pool:
        current = pool.submit(os.getenv, MARKER).result()

    assert stale != value
    assert current == value


def test_every_sweep_pool_passes_the_environment() -> None:
    source = (SCRIPTS / "sweep.py").read_text(encoding="utf-8")
    pools = source.count("ProcessPoolExecutor(\n")
    assert pools >= 1
    assert source.count("initializer=_inherit_environment,") == pools

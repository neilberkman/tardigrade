# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import copy
import errno
import fcntl
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from chain_corpus import (  # noqa: E402
    ChainCorpusError,
    CorpusPublishRefused,
    delta_payload_sha256,
    delta_provenance_refusals,
    empty_corpus,
    load_corpus,
    load_corpus_snapshot,
    load_delta,
    make_delta,
    seed_entry,
    write_corpus_atomic,
    write_corpus_atomic_if_unchanged,
    write_delta_atomic,
    write_delta_atomic_if_unchanged,
)


def _completed_delta(base, *, shard_index=0, shard_count=2):
    delta = make_delta(
        base,
        [],
        [],
        provenance={
            "firmware_sha256": "a" * 64,
            "campaign_sha256": "b" * 64,
            "producer_run_id": "c" * 32,
            "shard_index": shard_index,
            "shard_count": shard_count,
            "audit": {"status": "pending"},
        },
    )
    delta["provenance"]["audit"] = {
        "status": "passed",
        "report_sha256": "d" * 64,
        "delta_sha256": delta_payload_sha256(delta),
    }
    return delta


def test_passed_delta_payload_digest_refuses_post_audit_edit():
    delta = _completed_delta(empty_corpus())
    assert delta_provenance_refusals([delta], required=True) == []

    changed = copy.deepcopy(delta)
    changed["expected_outcome"] = "wrong_image"
    refusals = delta_provenance_refusals([changed], required=True)

    assert {item["rule"] for item in refusals} == {
        "delta_payload_mismatch"
    }


def test_working_corpus_compare_and_swap_preserves_concurrent_update(tmp_path):
    path = tmp_path / "working.yaml"
    write_corpus_atomic(path, empty_corpus())
    _, snapshot = load_corpus_snapshot(path)
    concurrent = dict(empty_corpus(), entries=[seed_entry("w[1]")])
    write_corpus_atomic(path, concurrent)
    concurrent_bytes = path.read_bytes()

    with pytest.raises(CorpusPublishRefused) as caught:
        write_corpus_atomic_if_unchanged(path, empty_corpus(), snapshot)

    assert caught.value.report["refused"][0]["rule"] == "working_corpus_changed"
    assert path.read_bytes() == concurrent_bytes


def test_owned_delta_replace_does_not_revive_superseded_run(tmp_path):
    path = tmp_path / "working.yaml.shard-0.delta.yaml"
    first = make_delta(
        empty_corpus(), [], [],
        provenance={
            "firmware_sha256": "0" * 64,
            "campaign_sha256": "0" * 64,
            "producer_run_id": "1" * 32,
            "shard_index": 0,
            "shard_count": 2,
            "audit": {"status": "pending"},
        },
    )
    write_delta_atomic(path, first)
    successor = copy.deepcopy(first)
    successor["provenance"]["producer_run_id"] = "2" * 32
    write_delta_atomic(path, successor)

    stale_completion = copy.deepcopy(first)
    stale_completion["provenance"]["firmware_sha256"] = "a" * 64
    with pytest.raises(ChainCorpusError, match="superseded"):
        write_delta_atomic_if_unchanged(path, stale_completion, first)

    assert load_delta(path) == successor


def test_cli_cas_refuses_to_overwrite_concurrent_working_corpus(
    tmp_path, monkeypatch
):
    from tardigrade import cli
    import chain_corpus

    working = tmp_path / "working.yaml"
    delta_path = tmp_path / "working.yaml.shard-0.delta.yaml"
    summary_path = tmp_path / "summary.json"
    write_corpus_atomic(working, empty_corpus())
    write_delta_atomic(delta_path, _completed_delta(empty_corpus()))
    concurrent = dict(empty_corpus(), entries=[seed_entry("w[3]")])
    guarded_write = chain_corpus.write_corpus_atomic_if_unchanged

    def interleaved_write(path, corpus, expected_snapshot):
        write_corpus_atomic(path, concurrent)
        return guarded_write(path, corpus, expected_snapshot)

    monkeypatch.setattr(
        chain_corpus, "write_corpus_atomic_if_unchanged", interleaved_write
    )

    assert cli.main([
        "corpus", "merge", str(delta_path),
        "--working", str(working),
        "--output", str(working),
        "--summary", str(summary_path),
    ]) == 1

    report = json.loads(summary_path.read_text(encoding="utf-8"))
    assert {item["rule"] for item in report["refused"]} == {
        "working_corpus_changed"
    }
    assert {
        entry["id"] for entry in load_corpus(working)["entries"]
    } == {concurrent["entries"][0]["id"]}


_GUARDED_REPLACE = """
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
import chain_corpus

kind, target, expected_path, replacement_path = sys.argv[2:6]
expected = Path(expected_path).read_bytes()
print("started", flush=True)
try:
    if kind == "delta":
        chain_corpus.write_delta_atomic_if_unchanged(
            target,
            chain_corpus.load_delta(replacement_path),
            expected_bytes=expected,
        )
    else:
        chain_corpus.write_corpus_atomic_if_unchanged(
            target, chain_corpus.load_corpus(replacement_path), expected
        )
except chain_corpus.ChainCorpusError:
    print("refused", flush=True)
else:
    print("written", flush=True)
"""


def _start_guarded_replace(kind, target, expected, replacement, temp_directory):
    temp_directory.mkdir()
    return subprocess.Popen(
        [
            sys.executable, "-c", _GUARDED_REPLACE, str(ROOT / "scripts"),
            kind, str(target), str(expected), str(replacement),
        ],
        env=dict(
            os.environ, TMPDIR=str(temp_directory), PYTHONDONTWRITEBYTECODE="1"
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def _open_fifo_once_read(path, reader):
    """Open a FIFO for writing as soon as ``reader`` has it open for reading."""
    while True:
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
        except OSError as exc:
            if exc.errno != errno.ENXIO:
                raise
        else:
            os.set_blocking(descriptor, True)
            return descriptor
        assert reader.poll() is None, reader.communicate()[1]


@pytest.mark.parametrize("kind", ["delta", "corpus"])
def test_guarded_replace_excludes_process_with_different_temp_directory(
    tmp_path, kind
):
    directory = tmp_path / "chains"
    directory.mkdir()
    if kind == "delta":
        target = directory / "working.yaml.shard-0.delta.yaml"
        original = make_delta(
            empty_corpus(), [], [],
            provenance={
                "firmware_sha256": "0" * 64,
                "campaign_sha256": "0" * 64,
                "producer_run_id": "1" * 32,
                "shard_index": 0,
                "shard_count": 2,
                "audit": {"status": "pending"},
            },
        )
        first = copy.deepcopy(original)
        first["provenance"]["firmware_sha256"] = "a" * 64
        second = copy.deepcopy(original)
        second["provenance"]["firmware_sha256"] = "b" * 64
        write = write_delta_atomic
    else:
        target = directory / "working.yaml"
        original = empty_corpus()
        first = dict(empty_corpus(), entries=[seed_entry("w[1]")])
        second = dict(empty_corpus(), entries=[seed_entry("w[2]")])
        write = write_corpus_atomic
    files = {}
    for name, content in (
        ("original", original), ("first", first), ("second", second)
    ):
        files[name] = tmp_path / (name + ".yaml")
        write(files[name], content)

    # The target starts as a FIFO, so the first writer stops inside its
    # guarded replace, reading the target, until the original bytes arrive.
    os.mkfifo(target)
    holder = _start_guarded_replace(
        kind, target, files["original"], files["first"], tmp_path / "tmp-a"
    )
    other = None
    feed = None
    probe = os.open(directory, os.O_RDONLY)
    try:
        assert holder.stdout.readline() == "started\n"
        feed = _open_fifo_once_read(target, holder)
        with pytest.raises(BlockingIOError):
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)

        other = _start_guarded_replace(
            kind, target, files["original"], files["second"], tmp_path / "tmp-b"
        )
        assert other.stdout.readline() == "started\n"
        with os.fdopen(feed, "wb") as stream:
            feed = None
            stream.write(files["original"].read_bytes())
        holder_out, holder_err = holder.communicate(timeout=120)
        other_out, other_err = other.communicate(timeout=120)
    finally:
        os.close(probe)
        if feed is not None:
            os.close(feed)
        for process in (holder, other):
            if process is not None and process.poll() is None:
                process.kill()
                process.communicate()

    assert (holder.returncode, holder_out) == (0, "written\n"), holder_err
    assert (other.returncode, other_out) == (0, "refused\n"), other_err
    assert target.read_bytes() == files["first"].read_bytes()
    assert [path.name for path in directory.iterdir()] == [target.name]

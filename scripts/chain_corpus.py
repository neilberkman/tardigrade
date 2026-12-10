# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Deterministic persistence and result classification for chain corpora."""

from __future__ import annotations

import copy
import errno
import fcntl
import hashlib
import os
import re
import secrets
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, MutableMapping, Sequence

import yaml

from chain_keys import canonical, cut_identity, digest, entry_id
from verdicts import classify_failed_verdict_causes, recorded_verdict_causes
from fault_classification import (
    result_has_issues,
    result_is_infrastructure_error,
    result_is_invalidated_finding,
    result_is_skipped,
    result_is_timeout,
    result_issue_reasons,
)

_YAML_SAFE_LOADER = (
    yaml.CSafeLoader
    if getattr(yaml, "__with_libyaml__", False) and hasattr(yaml, "CSafeLoader")
    else yaml.SafeLoader
)
_YAML_DELTA_DUMPER = (
    yaml.CSafeDumper
    if getattr(yaml, "__with_libyaml__", False) and hasattr(yaml, "CSafeDumper")
    else yaml.SafeDumper
)


def _yaml_safe_load(stream: str | bytes) -> Any:
    return yaml.load(stream, Loader=_YAML_SAFE_LOADER)


SCHEMA_VERSION = 1
DELTA_SCHEMA_VERSION = 2
SIGNATURE_VERSION = 2

# Canonical corpus enumeration constants (items 309, 310).
REPLAY_CLASSIFICATIONS = (
    "first_replay",
    "fails_the_same_way",
    "fails_differently",
    "now_passes",
    "fails_again_after_passing",
    "still_passes",
    "not_found",
    "retired_not_found",
    "approximate_replay",
    "incomplete_replay",
)

ENTRY_CLASSIFICATIONS = REPLAY_CLASSIFICATIONS + ("new",)

UPDATE_SUMMARY_COUNTERS = (
    "known_failing",
    "fixed",
    "regressed",
    "new",
    "not_found",
    "incomplete",
    "classifications",
    "entries",
    "discoveries",
    "rekeyed",
    "group_size_refreshed",
    "retired",
    "displaced_by_failure",
    "entries_approximate",
    "entries_not_found",
)

DEFERRED_REPLAY_REASONS = (
    "replay_entry_limit",
    "replay_wall_time_limit",
)

# ``reason`` of a ``budget_exhausted`` replay record whose boot before the
# entry's last cut was cut off by the per-boot point budget.
POINT_BUDGET_REPLAY_REASON = "point_budget_exceeded"

# ``provenance.audit.status`` of a shard delta.  ``pending`` is the marker an
# audit writes when it claims the delta; the others are the result it records.
DELTA_AUDIT_STATUSES = (
    "pending",
    "failed",
    "failed_findings",
    "failed_search_bound",
    "passed",
)
# Results recorded with ``delta_sha256`` over the completed delta.
SIGNED_DELTA_AUDIT_STATUSES = ("passed", "failed_findings", "failed_search_bound")
# Published only when the caller allows bounded searches.
BOUNDED_SEARCH_DELTA_AUDIT_STATUS = "failed_search_bound"

SKIPPED_SIBLING_REASONS = (
    "audit_not_passed",
    "firmware_mismatch",
    "campaign_mismatch",
    "base_mismatch",
    "shard_count_mismatch",
    "filename_shard_mismatch",
    "invalid_delta",
    "duplicate_shard_index",
)

RETIREMENT_REASONS = (
    "corpus_size_limit",
    "displaced_by_failure",
    "superseded",
    "removed_by_merge",
)

# A not-found retirement names the entry's consecutive not-found run count in
# its reason, so it is matched by this pattern instead of being enumerated.
NOT_FOUND_RETIREMENT_REASON_PATTERN = r"^not_found_for_[0-9]+_runs$"

# Fields the loader accepts at the top level of a corpus file, on an active or
# retired entry, and on a cut key. The corpus JSON Schema declares the same
# fields.
CORPUS_FIELDS = ("schema_version", "entries", "retired", "replay_generation")
ENTRY_FIELDS = (
    "id", "keys", "point_ids", "signature", "signature_version",
    "state_identity", "purposes",
    "last_outcome", "last_classification", "last_resolution", "not_found_runs",
    "ever_passed", "pass_streak", "failure_streak", "retired_reason",
    "coverage_signature", "seed_ids", "superseded_by",
    "supersession_reason", "supersession_forced", "displaced_by",
    "last_replayed_generation",
)
KEY_IDENTITY_FIELDS = ("kind", "function", "call_chain", "target", "occurrence")
KEY_HINT_FIELDS = ("index_hint", "group_size_hint", "call_chain_occurrence_hint")

CORPUS_PROTECTED_BREAKDOWN_KEYS = (
    "boundaries",
    "seeds",
    "failure_owners",
    "history",
)

CORPUS_SUMMARY_STATUSES = (
    "published",
    "refused",
    "validated_exploration_shard",
)

CORPUS_REFUSAL_RULES = (
    "audit_delta_identity_missing",
    "audit_failed",
    "audit_incomplete",
    "audit_report_identity_missing",
    "audit_search_bound",
    "campaign_identity_missing",
    "complete_replay_listing",
    "conflicting_final_replay_rows",
    "corpus_refused",
    "deferred_replay_manifest",
    "delta_payload_mismatch",
    "delta_provenance_missing",
    "duplicate_replay_record",
    "duplicate_shard_identity",
    "error_on_approximate",
    "error_on_deferred",
    "error_on_different_failure",
    "error_on_not_found",
    "error_on_regression",
    "ever_passed_history",
    "filename_shard_mismatch",
    "firmware_identity_missing",
    "incompatible_campaign",
    "incompatible_firmware",
    "incompatible_shard_count",
    "incomplete_replay_evidence",
    "incomplete_replay_status",
    "invalid_delta",
    "invalid_output",
    "invalid_supersession",
    "missing_final_replay_row",
    "missing_replay_record",
    "missing_replay_shard",
    "plan_requires_recovery_trace",
    "protected_entries_exceed_max_entries",
    "protected_purpose_history",
    "recorded_key_history",
    "resolved_seed_identity",
    "shard_count_mismatch",
    "shard_identity_invalid",
    "working_base",
    "working_corpus_changed",
    "write_failed",
)

CORPUS_REPLAY_ROW_KEYS = (
    "entry_id",
    "prefix_entry_id",
    "final",
    "previous_outcome",
    "previous_signature",
    "resolutions",
    "recorded_keys",
    "recorded_point_ids",
    "classification",
    "current_outcome",
    "key",
)

_POINT = re.compile(r"^\s*([we])\[(\d+)\]\s*$", re.IGNORECASE)
_RETIREMENT_FIELDS = frozenset({
    "retired_reason", "superseded_by", "supersession_reason",
    "supersession_forced", "displaced_by",
})
_REPLAY_HISTORY_FIELDS = frozenset({
    "last_outcome", "last_classification", "last_resolution",
    "not_found_runs", "ever_passed", "pass_streak", "failure_streak",
    "signature_version",
})


class ChainCorpusError(ValueError):
    pass


class CorpusSizeLimitError(ChainCorpusError):
    def __init__(
        self,
        protected_count: int,
        max_entries: int,
        summary: Dict[str, Any],
        protected_breakdown: Mapping[str, int] | None = None,
    ):
        breakdown = dict(protected_breakdown or {})
        message = (
            "merge refused: {} protected entries exceed max_entries {}; "
            "raise max_entries to at least {}; protected breakdown: "
            "boundaries {}, seeds {}, failure owners {}, history {}".format(
                protected_count,
                max_entries,
                protected_count,
                int(breakdown.get("boundaries", 0)),
                int(breakdown.get("seeds", 0)),
                int(breakdown.get("failure_owners", 0)),
                int(breakdown.get("history", 0)),
            )
        )
        super().__init__(message)
        self.protected_count = protected_count
        self.max_entries = max_entries
        self.summary = summary
        self.report = {
            "status": "refused",
            "added": [],
            "retired": [],
            "retired_ids": [],
            "kept": [],
            "refused": [{
                "rule": "protected_entries_exceed_max_entries",
                "protected_count": protected_count,
                "protected_breakdown": {
                    "boundaries": int(breakdown.get("boundaries", 0)),
                    "seeds": int(breakdown.get("seeds", 0)),
                    "failure_owners": int(breakdown.get("failure_owners", 0)),
                    "history": int(breakdown.get("history", 0)),
                },
                "max_entries": max_entries,
                "reason": message,
            }],
            "merge_summary": summary,
        }


class CorpusPublishRefused(ChainCorpusError):
    def __init__(self, report: Dict[str, Any]):
        reasons = report.get("refused") or []
        super().__init__(
            "corpus publish refused: "
            + "; ".join(str(item.get("reason") or item) for item in reasons)
        )
        self.report = report


def empty_corpus() -> Dict[str, Any]:
    return {"schema_version": SCHEMA_VERSION, "entries": [], "retired": []}


def parse_point_chain(value: Any) -> List[Dict[str, Any]]:
    """Parse a point-id chain such as ``w[14] -> e[2] -> w[3]``."""
    if isinstance(value, str):
        tokens = re.split(r"\s*(?:->|,)\s*", value.strip())
    elif isinstance(value, (list, tuple)):
        tokens = list(value)
    else:
        raise ChainCorpusError("corpus seed chain must be point-id text or a list")
    points: List[Dict[str, Any]] = []
    for token in tokens:
        match = _POINT.fullmatch(str(token))
        if not match:
            raise ChainCorpusError(
                "invalid corpus point id {!r}; expected w[index] or e[index]".format(token)
            )
        points.append({
            "kind": "write" if match.group(1).lower() == "w" else "erase",
            "index": int(match.group(2)),
        })
    if not points:
        raise ChainCorpusError("corpus seed chain must not be empty")
    return points


def seed_entry(value: Any) -> Dict[str, Any]:
    points = parse_point_chain(value)
    return {
        "id": "seed-" + digest(points)[:24],
        "point_ids": [
            ("w" if point["kind"] == "write" else "e") + "[{}]".format(point["index"])
            for point in points
        ],
        "purposes": ["seed"],
        "not_found_runs": 0,
        "ever_passed": False,
    }


def _entry_seed_ids(entry: Mapping[str, Any]) -> set[str]:
    if entry.get("point_ids"):
        return {entry["id"]}
    if "seed_ids" in entry:
        return set(entry["seed_ids"])
    if "seed" in entry.get("purposes", ()):
        # Older files kept the seed purpose and the resolved index hints.
        points = [{"kind": key["kind"], "index": key["index_hint"]} for key in entry["keys"]]
        return {"seed-" + digest(points)[:24]}
    return set()


def _validate_key(
    key: Any,
    context: str,
    *,
    require_index_hint: bool = True,
) -> Dict[str, Any]:
    if not isinstance(key, dict):
        raise ChainCorpusError(context + " must be a mapping")
    required = set(KEY_IDENTITY_FIELDS)
    optional = set(KEY_HINT_FIELDS)
    if require_index_hint:
        required.add("index_hint")
        optional.discard("index_hint")
    missing = sorted(required - set(key))
    unknown = sorted(set(key) - required - optional)
    if missing or unknown:
        details = []
        if missing:
            details.append("missing " + ", ".join(missing))
        if unknown:
            details.append("unknown " + ", ".join(unknown))
        raise ChainCorpusError(context + ": " + "; ".join(details))
    if key["kind"] not in ("write", "erase"):
        raise ChainCorpusError(context + ".kind must be write or erase")
    if not isinstance(key["function"], str) or not key["function"]:
        raise ChainCorpusError(context + ".function must be non-empty text")
    if not isinstance(key["call_chain"], list) or not all(
        isinstance(item, str) and item for item in key["call_chain"]
    ):
        raise ChainCorpusError(context + ".call_chain must be a list of function names")
    target = key["target"]
    if not isinstance(target, dict) or set(target) not in ({"address"}, {"range", "offset"}):
        raise ChainCorpusError(context + ".target must contain address or range and offset")
    if "address" in target and (type(target["address"]) is not int or target["address"] < 0):
        raise ChainCorpusError(context + ".target.address must be a non-negative integer")
    if "range" in target and (not isinstance(target["range"], str) or not target["range"]):
        raise ChainCorpusError(context + ".target.range must be non-empty text")
    if "offset" in target and (type(target["offset"]) is not int or target["offset"] < 0):
        raise ChainCorpusError(context + ".target.offset must be a non-negative integer")
    if type(key["occurrence"]) is not int or key["occurrence"] < 1:
        raise ChainCorpusError(context + ".occurrence must be a positive integer")
    if "index_hint" in key and (type(key["index_hint"]) is not int or key["index_hint"] < 0):
        raise ChainCorpusError(context + ".index_hint must be a non-negative integer")
    for field in ("group_size_hint", "call_chain_occurrence_hint"):
        if field in key and (
            type(key[field]) is not int or key[field] < 1
        ):
            raise ChainCorpusError(context + ".{} must be a positive integer".format(field))
    return copy.deepcopy(key)


def _normalize_entry(raw: Any, context: str) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise ChainCorpusError(context + " must be a mapping")
    unknown = sorted(set(raw) - set(ENTRY_FIELDS))
    if unknown:
        raise ChainCorpusError(context + " has unknown keys: " + ", ".join(unknown))
    keys = raw.get("keys")
    points = raw.get("point_ids")
    if bool(keys) == bool(points):
        raise ChainCorpusError(context + " must contain exactly one of keys or point_ids")
    entry = copy.deepcopy(raw)
    if keys:
        if not isinstance(keys, list):
            raise ChainCorpusError(context + ".keys must be a list")
        entry["keys"] = [
            _validate_key(key, "{}.keys[{}]".format(context, index))
            for index, key in enumerate(keys)
        ]
        expected_id = entry_id(entry["keys"])
        if entry.get("id") not in (None, expected_id):
            raise ChainCorpusError(context + ".id does not match its keys")
        entry["id"] = expected_id
    else:
        seed = seed_entry(points)
        entry["id"] = seed["id"]
        entry["point_ids"] = seed["point_ids"]
    purposes = entry.get("purposes") or []
    if not isinstance(purposes, list) or not all(isinstance(item, str) for item in purposes):
        raise ChainCorpusError(context + ".purposes must be a list of strings")
    if points:
        purposes = [*purposes, "seed"]
    entry["purposes"] = sorted(set(purposes))
    if "seed_ids" in entry:
        aliases = entry["seed_ids"]
        if not keys or not isinstance(aliases, list) or any(
            not isinstance(alias, str) or not re.fullmatch(r"seed-[a-f0-9]{24}", alias)
            for alias in aliases
        ):
            raise ChainCorpusError(context + ".seed_ids must list seed IDs on a keyed entry")
        entry["seed_ids"] = sorted(set(aliases))
    for field in ("superseded_by", "displaced_by"):
        if field in entry and (
            not isinstance(entry[field], str)
            or not re.fullmatch(r"chain-[a-f0-9]{24}", entry[field])
        ):
            raise ChainCorpusError(context + ".{} must be a chain ID".format(field))
    if "supersession_reason" in entry and (
        not isinstance(entry["supersession_reason"], str)
        or not entry["supersession_reason"].strip()
    ):
        raise ChainCorpusError(context + ".supersession_reason must be non-empty text")
    if (
        "supersession_forced" in entry
        and type(entry["supersession_forced"]) is not bool
    ):
        raise ChainCorpusError(context + ".supersession_forced must be a boolean")
    if "signature_version" in entry:
        sig_ver = entry["signature_version"]
        if type(sig_ver) is not int or sig_ver < 1:
            raise ChainCorpusError(context + ".signature_version must be a positive integer")
    for field, default in (("not_found_runs", 0), ("pass_streak", 0), ("failure_streak", 0)):
        value = entry.get(field, default)
        if type(value) is not int or value < 0:
            raise ChainCorpusError(context + "." + field + " must be a non-negative integer")
        entry[field] = value
    if "last_replayed_generation" in entry:
        gen_val = entry["last_replayed_generation"]
        if type(gen_val) is not int or gen_val < 0:
            raise ChainCorpusError(
                context + ".last_replayed_generation must be a non-negative integer"
            )
        if gen_val == 0:
            entry.pop("last_replayed_generation", None)
    entry["ever_passed"] = bool(entry.get("ever_passed", False))
    return entry


def supersede_corpus_entry(
    corpus: Mapping[str, Any],
    source_id: str,
    successor_keys: Sequence[Mapping[str, Any]],
    *,
    reason: str,
    force: bool = False,
) -> tuple[Dict[str, Any], Dict[str, Any]]:
    """Retire one protected keyed entry in favor of an explicit successor."""
    normalized = normalize_corpus(dict(corpus))
    reason = str(reason or "").strip()
    if not reason:
        raise ChainCorpusError("supersession reason must be non-empty")
    active = {entry["id"]: copy.deepcopy(entry) for entry in normalized["entries"]}
    retired = {
        entry["id"]: copy.deepcopy(entry) for entry in normalized["retired"]
    }
    source = active.get(str(source_id))
    if source is None:
        raise ChainCorpusError("active corpus entry {} was not found".format(source_id))
    if not source.get("keys"):
        raise ChainCorpusError("only a keyed corpus entry can be superseded")
    protected = sorted(
        _SIZE_PROTECTED_PURPOSES.intersection(source.get("purposes") or ())
    )
    if not protected:
        raise ChainCorpusError("entry {} has no protected purpose".format(source_id))

    keys = [
        _validate_key(dict(key), "successor_keys[{}]".format(index))
        for index, key in enumerate(successor_keys or ())
    ]
    if not keys:
        raise ChainCorpusError("successor keys must not be empty")
    successor_id = entry_id(keys)
    if successor_id == source["id"]:
        raise ChainCorpusError("successor keys identify the entry being superseded")

    latest = source.get("last_resolution") or []
    eligible_resolution = any(
        isinstance(item, Mapping)
        and (
            item.get("status") == "not_found"
            or (
                item.get("status") == "approximate"
                and "occurrence" in (item.get("differences") or ())
            )
        )
        for item in latest
    )
    eligible = bool(source.get("not_found_runs")) or eligible_resolution
    if not eligible and not force:
        missing_stability_hints = any(
            "group_size_hint" not in key
            or "call_chain_occurrence_hint" not in key
            for key in source["keys"]
        )
        if missing_stability_hints:
            raise ChainCorpusError(
                "entry {} has keys without stability hints and no eligible latest "
                "replay; set state_search.replay_only: true and replay the corpus "
                "on its recorded firmware before changing that firmware, or use "
                "--force with an auditable reason".format(source_id)
            )
        raise ChainCorpusError(
            "entry {} has no latest not-found or occurrence-change replay; "
            "use --force with an auditable reason".format(source_id)
        )

    active.pop(source["id"])
    existing = active.get(successor_id)
    if existing is None and successor_id in retired:
        existing = retired.pop(successor_id)
        for field in _RETIREMENT_FIELDS:
            existing.pop(field, None)
    if existing is None:
        successor: Dict[str, Any] = {
            "id": successor_id,
            "keys": copy.deepcopy(keys),
            "purposes": protected,
            "not_found_runs": 0,
            "ever_passed": False,
        }
    else:
        successor = copy.deepcopy(existing)
        successor["purposes"] = sorted(
            set(successor.get("purposes") or ()) | set(protected)
        )
    seed_ids = _entry_seed_ids(source)
    if seed_ids:
        successor["seed_ids"] = sorted(
            set(successor.get("seed_ids") or ()) | seed_ids
        )
    active[successor_id] = successor

    retired_source = copy.deepcopy(source)
    retired_source["retired_reason"] = "superseded"
    retired_source["superseded_by"] = successor_id
    retired_source["supersession_reason"] = reason
    if force:
        retired_source["supersession_forced"] = True
    retired[source["id"]] = retired_source
    result_payload: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "entries": sorted(active.values(), key=lambda item: item["id"]),
        "retired": sorted(retired.values(), key=lambda item: item["id"]),
    }
    if normalized.get("replay_generation"):
        result_payload["replay_generation"] = normalized["replay_generation"]
    result = normalize_corpus(result_payload)
    guard = _corpus_history_guard(normalized, result, [])
    if guard["refused"]:
        raise CorpusPublishRefused({
            "status": "refused",
            "added": [],
            "retired": [],
            "retired_ids": [],
            "kept": sorted(active),
            "superseded": [],
            "refused": guard["refused"],
        })
    summary = {
        "status": "published",
        "added": [],
        "retired": [],
        "retired_ids": [],
        "kept": sorted(set(active) - {successor_id}),
        "superseded": [{
            "entry_id": source["id"],
            "successor_id": successor_id,
            "reason": reason,
            "forced": bool(force),
        }],
        "refused": [],
    }
    if existing is None:
        summary["added"] = [successor_id]
    return result, summary


def normalize_corpus(raw: Any) -> Dict[str, Any]:
    if raw is None:
        return empty_corpus()
    if not isinstance(raw, dict):
        raise ChainCorpusError("chain corpus must be a mapping")
    unknown = sorted(set(raw) - set(CORPUS_FIELDS))
    if unknown:
        raise ChainCorpusError("chain corpus has unknown keys: " + ", ".join(unknown))
    if raw.get("schema_version") != SCHEMA_VERSION:
        raise ChainCorpusError("unsupported chain corpus schema version")
    normalized = empty_corpus()
    if "replay_generation" in raw:
        rg = raw["replay_generation"]
        if type(rg) is not int or rg < 0:
            raise ChainCorpusError("chain corpus replay_generation must be a non-negative integer")
        if rg > 0:
            normalized["replay_generation"] = rg
    for section in ("entries", "retired"):
        values = raw.get(section, [])
        if not isinstance(values, list):
            raise ChainCorpusError("chain corpus {} must be a list".format(section))
        seen = set()
        for index, value in enumerate(values):
            entry = _normalize_entry(value, "{}[{}]".format(section, index))
            if entry["id"] in seen:
                raise ChainCorpusError("duplicate chain corpus entry " + entry["id"])
            seen.add(entry["id"])
            normalized[section].append(entry)
        normalized[section].sort(key=lambda item: item["id"])
    return normalized


def _import_seeds(corpus: Mapping[str, Any], seeds: Sequence[Any]) -> Dict[str, Any]:
    corpus = normalize_corpus(dict(corpus))
    by_id = {entry["id"]: entry for entry in corpus["entries"]}
    imported = {
        seed_id for section in ("entries", "retired") for entry in corpus[section]
        for seed_id in _entry_seed_ids(entry)
    }
    for value in seeds:
        entry = seed_entry(value)
        if entry["id"] not in imported:
            by_id.setdefault(entry["id"], entry)
    corpus["entries"] = sorted(by_id.values(), key=lambda item: item["id"])
    return normalize_corpus(corpus)


def load_corpus_snapshot(
    path: Path | str, seeds: Sequence[Any] = ()
) -> tuple[Dict[str, Any], bytes | None]:
    """Load a corpus and return the exact bytes used for guarded publication."""
    source = Path(path)
    try:
        snapshot = source.read_bytes()
    except FileNotFoundError:
        snapshot = None
    except OSError as exc:
        raise ChainCorpusError(
            "cannot read chain corpus {}: {}".format(source, exc)
        ) from exc
    if snapshot is None:
        corpus = empty_corpus()
    else:
        try:
            raw = _yaml_safe_load(snapshot.decode("utf-8"))
        except (UnicodeDecodeError, yaml.YAMLError) as exc:
            raise ChainCorpusError(
                "cannot read chain corpus {}: {}".format(source, exc)
            ) from exc
        corpus = normalize_corpus(raw)
    return _import_seeds(corpus, seeds), snapshot


def load_corpus(path: Path | str, seeds: Sequence[Any] = ()) -> Dict[str, Any]:
    corpus, _ = load_corpus_snapshot(path, seeds)
    return corpus


def _plain(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _plain(value[key]) for key in sorted(value)}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def corpus_text(corpus: Mapping[str, Any]) -> str:
    normalized = normalize_corpus(dict(corpus))
    return yaml.safe_dump(
        _plain(normalized), sort_keys=False, default_flow_style=False,
        allow_unicode=False, width=1000,
    )


def delta_text(delta: Mapping[str, Any]) -> str:
    return yaml.dump(
        _plain(delta),
        Dumper=_YAML_DELTA_DUMPER,
        sort_keys=False,
        default_flow_style=False,
        allow_unicode=False,
        width=1000,
    )


def delta_payload_sha256(delta: Mapping[str, Any]) -> str:
    """Digest all delta semantics except the completion record's own digests.

    A completion record that lists its verdict causes decides with them, and
    with its status, how the delta is published, so both are digested.  A
    record without the list (every ``passed`` delta, and one written before
    causes were recorded) is left out as a whole.
    """
    payload = copy.deepcopy(dict(delta))
    provenance = payload.get("provenance")
    if isinstance(provenance, Mapping):
        provenance = dict(provenance)
        audit = provenance.pop("audit", None)
        if isinstance(audit, Mapping) and "verdict_cause_ids" in audit:
            provenance["audit"] = {
                "status": audit.get("status"),
                "verdict_cause_ids": audit.get("verdict_cause_ids"),
            }
        payload["provenance"] = provenance
    return hashlib.sha256(canonical(_plain(payload)).encode("ascii")).hexdigest()


@contextmanager
def _target_lock(target: Path):
    """Hold the exclusive lock that guards replacing ``target``.

    The lock is an advisory ``flock`` on the directory that holds the target.
    Every process that replaces the file opens that same directory, whatever
    its temp directory or user, so a compare-then-replace is exclusive. It
    adds no file to the directory.
    """
    directory = target.parent
    directory.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(directory, os.O_RDONLY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


def create_umask_temp_file(directory: Path, prefix: str, suffix: str) -> tuple[int, str]:
    """Create a unique temp file honoring the process umask (unlike mkstemp 0600)."""
    for _ in range(100):
        candidate = str(directory / f"{prefix}{secrets.token_hex(6)}{suffix}")
        try:
            fd = os.open(
                candidate,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o666,
            )
            return fd, candidate
        except FileExistsError:
            continue
    raise OSError(errno.EEXIST, "could not create unique temporary file", str(directory))


_create_umask_temp_file = create_umask_temp_file


def _write_text_atomic_unlocked(target: Path, text: str) -> None:
    descriptor, temporary_name = _create_umask_temp_file(
        target.parent, prefix="." + target.name + ".", suffix=".tmp"
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, target)
    finally:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass


def write_corpus_atomic(path: Path | str, corpus: Mapping[str, Any]) -> None:
    target = Path(path)
    with _target_lock(target):
        _write_text_atomic_unlocked(target, corpus_text(corpus))


def write_corpus_atomic_if_unchanged(
    path: Path | str,
    corpus: Mapping[str, Any],
    expected_snapshot: bytes | None,
) -> None:
    """Replace a working corpus only while its loaded byte snapshot is current."""
    target = Path(path)
    with _target_lock(target):
        try:
            current = target.read_bytes()
        except FileNotFoundError:
            current = None
        if current != expected_snapshot:
            raise CorpusPublishRefused({
                "status": "refused",
                "added": [],
                "retired": [],
                "kept": [],
                "refused": [{
                    "rule": "working_corpus_changed",
                    "reason": (
                        "working corpus changed after it was loaded; "
                        "rerun the publication against the current corpus"
                    ),
                }],
            })
        _write_text_atomic_unlocked(target, corpus_text(corpus))


def write_delta_atomic(path: Path | str, delta: Mapping[str, Any]) -> bytes:
    target = Path(path)
    rendered = delta_text(delta)
    with _target_lock(target):
        _write_text_atomic_unlocked(target, rendered)
    return rendered.encode("utf-8")


def write_delta_atomic_if_unchanged(
    path: Path | str,
    delta: Mapping[str, Any],
    expected_delta: Mapping[str, Any] | bytes | None = None,
    *,
    expected_bytes: bytes | None = None,
) -> bytes:
    """Advance a shard delta only if this run still owns the on-disk file."""
    target = Path(path)
    if expected_bytes is not None:
        expected = bytes(expected_bytes)
    elif isinstance(expected_delta, (bytes, bytearray)):
        expected = bytes(expected_delta)
    elif expected_delta is not None:
        expected = delta_text(expected_delta).encode("utf-8")
    else:
        raise ValueError("expected_delta or expected_bytes is required")
    with _target_lock(target):
        try:
            current = target.read_bytes()
        except FileNotFoundError:
            current = None
        if current != expected:
            raise ChainCorpusError(
                "chain corpus shard delta was superseded by another run"
            )
        rendered = delta_text(delta)
        _write_text_atomic_unlocked(target, rendered)
    return rendered.encode("utf-8")


def replay_order(entries: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    def priority(entry: Mapping[str, Any]):
        outcome = str(entry.get("last_outcome") or "")
        purposes = set(entry.get("purposes") or ())
        if outcome == "pass":
            bucket = 0
        elif outcome == "fail" or "failure" in purposes:
            bucket = 1
        else:
            bucket = 2
        return bucket, str(entry.get("id") or "")
    return [copy.deepcopy(dict(entry)) for entry in sorted(entries, key=priority)]


def replay_schedule_order(entries: Iterable[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Order active entries for live replay, rotating least-recently-replayed first.

    Within the same ``last_replayed_generation`` (including legacy corpora where
    all entries default to 0), preserves ``replay_order`` (passing first, then
    failing, then remaining entries, each in ID order).
    """
    def priority(entry: Mapping[str, Any]):
        outcome = str(entry.get("last_outcome") or "")
        purposes = set(entry.get("purposes") or ())
        if outcome == "pass":
            bucket = 0
        elif outcome == "fail" or "failure" in purposes:
            bucket = 1
        else:
            bucket = 2
        last_gen = int(entry.get("last_replayed_generation", 0) or 0)
        return last_gen, bucket, str(entry.get("id") or "")
    return [copy.deepcopy(dict(entry)) for entry in sorted(entries, key=priority)]


def _result_finding_codes(value: Any, context: str) -> List[str]:
    """Return finding codes without treating scalar text as a code list."""
    if value is None:
        return []
    if not isinstance(value, (list, tuple, set)):
        raise ChainCorpusError("{} must be a list of finding-code strings".format(context))
    codes: List[str] = []
    for index, code in enumerate(value):
        if not isinstance(code, str) or not code.strip():
            raise ChainCorpusError(
                "{}[{}] must be a non-empty finding-code string".format(
                    context, index
                )
            )
        codes.append(code)
    return codes


def _result_affected_paths(row: Mapping[str, Any]) -> List[str]:
    """Return sorted, value-free semantic paths affected by invariant/assertion failures."""
    paths: set[str] = set()

    def _add_path(raw: Any) -> None:
        if isinstance(raw, str):
            text = raw.strip()
            if text:
                paths.add(text)

    for violation in row.get("invariant_violations") or ():
        if not isinstance(violation, Mapping):
            continue
        details = violation.get("details")
        if not isinstance(details, Mapping):
            continue
        _add_path(details.get("path"))
        for list_key in ("affected_paths", "rewritten_paths"):
            raw_list = details.get(list_key)
            if isinstance(raw_list, (list, tuple, set)):
                for item in raw_list:
                    _add_path(item)
        for detail_key in ("violations", "after_cut", "after_repeat"):
            items = details.get(detail_key)
            if isinstance(items, (list, tuple)):
                for item in items:
                    if isinstance(item, Mapping):
                        _add_path(item.get("path"))

    for failure in row.get("semantic_assertion_failures") or ():
        if isinstance(failure, Mapping):
            _add_path(failure.get("path"))

    for evidence in row.get("fault_evidence") or ():
        if not isinstance(evidence, Mapping):
            continue
        is_finding = evidence.get("passed") is False or any(
            evidence.get(field) for field in ("finding", "finding_code", "code")
        )
        if not is_finding:
            continue
        _add_path(evidence.get("path"))
        raw_paths = evidence.get("affected_paths")
        if isinstance(raw_paths, (list, tuple, set)):
            for item in raw_paths:
                _add_path(item)

    return sorted(paths)


def result_signature(
    row: Mapping[str, Any],
    expected_outcome: str = "success",
    *,
    signature_version: int = SIGNATURE_VERSION,
) -> Dict[str, Any]:
    findings = set()
    if int(signature_version) >= 2:
        findings.update(_result_finding_codes(row.get("finding_codes"), "row.finding_codes"))
    failed_checks = set()
    for evidence in row.get("fault_evidence") or ():
        if not isinstance(evidence, dict):
            continue
        for field in ("finding", "finding_code", "code"):
            if evidence.get(field):
                findings.add(str(evidence[field]))
        if evidence.get("check") and evidence.get("passed") is False:
            failed_checks.add(str(evidence["check"]))
    for violation in row.get("invariant_violations") or ():
        if isinstance(violation, dict):
            if violation.get("name"):
                failed_checks.add(str(violation["name"]))
            if violation.get("finding"):
                findings.add(str(violation["finding"]))
            findings.update(_result_finding_codes(
                violation.get("finding_codes"),
                "invariant_violations.finding_codes",
            ))
            details = violation.get("details")
            if isinstance(details, dict):
                findings.update(_result_finding_codes(
                    details.get("finding_codes"),
                    "invariant_violations.details.finding_codes",
                ))
                if details.get("finding_code"):
                    findings.add(str(details["finding_code"]))
        elif violation:
            failed_checks.add(str(violation))
    affected_paths = _result_affected_paths(row)
    signature = {
        "outcome": str(row.get("boot_outcome") or "unknown"),
        "issue_reasons": sorted(result_issue_reasons(dict(row), expected_outcome)),
    }
    if row.get("fault_class"):
        signature["fault_class"] = str(row["fault_class"])
    if findings:
        signature["finding_codes"] = sorted(findings)
    if failed_checks:
        signature["failed_checks"] = sorted(failed_checks)
    if affected_paths:
        signature["affected_paths"] = affected_paths
    return signature


def result_is_incomplete_replay(row: Mapping[str, Any]) -> bool:
    """Return True when *row* has no terminal pass/fail outcome for corpus grading."""
    row_dict = dict(row)
    return bool(
        result_is_timeout(row_dict)
        or result_is_invalidated_finding(row_dict)
        or result_is_infrastructure_error(row_dict)
        or result_is_skipped(row_dict)
    )


def result_outcome(row: Mapping[str, Any], expected_outcome: str = "success") -> str:
    if result_is_incomplete_replay(row):
        return "incomplete"
    return "fail" if result_has_issues(dict(row), expected_outcome) else "pass"


def replay_classification(
    previous: Mapping[str, Any],
    current_outcome: str,
    current_signature: Mapping[str, Any],
    *,
    current_row: Mapping[str, Any] | None = None,
    expected_outcome: str = "success",
) -> str:
    prior_outcome = previous.get("last_outcome")
    prior_signature = previous.get("signature")
    ever_passed = bool(previous.get("ever_passed"))
    if prior_outcome not in ("pass", "fail") and not ever_passed:
        return "first_replay"
    if current_outcome == "pass":
        return "now_passes" if prior_outcome == "fail" else "still_passes"
    if ever_passed or prior_outcome == "pass":
        return "fails_again_after_passing"
    if prior_signature:
        compared_current = [current_signature]
        prior_version = previous.get("signature_version")
        is_legacy_signature = (
            prior_version is None
            or (
                type(prior_version) is int
                and prior_version < SIGNATURE_VERSION
            )
        )
        if (
            is_legacy_signature
            and isinstance(prior_signature, Mapping)
            and isinstance(current_signature, Mapping)
        ):
            # When comparing against an older signature derivation, restrict
            # the current signature to the components that older derivation
            # computed (affected_paths and row-level finding_codes). The
            # refreshed entry stores SIGNATURE_VERSION so later runs compare
            # in full.
            adjusted = dict(current_signature)
            if "affected_paths" not in prior_signature:
                adjusted.pop("affected_paths", None)
            compared_current = []
            if prior_version is None:
                # Row-level finding_codes entered the stored signature before
                # signature_version was recorded, so an unversioned signature
                # may have been stored with or without them. Either form of
                # the current signature identifies the same failure.
                compared_current.append(dict(adjusted))
            if current_row is not None:
                legacy_sig = result_signature(
                    current_row, expected_outcome, signature_version=1
                )
                if "finding_codes" in legacy_sig:
                    adjusted["finding_codes"] = legacy_sig["finding_codes"]
                else:
                    adjusted.pop("finding_codes", None)
            elif "finding_codes" not in prior_signature:
                adjusted.pop("finding_codes", None)
            compared_current.append(adjusted)
        prior_canonical = canonical(prior_signature)
        if all(
            prior_canonical != canonical(candidate)
            for candidate in compared_current
        ):
            return "fails_differently"
    return "fails_the_same_way"


def _keys_from_row(row: Mapping[str, Any]) -> List[Dict[str, Any]]:
    search = row.get("recovery_state_search") or {}
    cuts = (search.get("chain") or {}).get("cuts") or ()
    keys = [cut.get("corpus_key") for cut in cuts if isinstance(cut, dict)]
    if not keys or any(not isinstance(key, dict) for key in keys):
        return []
    return [copy.deepcopy(key) for key in keys]


def _coverage_contribution(row: Mapping[str, Any]) -> List[Any]:
    coverage = (row.get("recovery_state_search") or {}).get("coverage") or {}
    if not coverage.get("reached_new_coverage"):
        return []
    raw = row.get("recovery_coverage") or {}
    return list(raw.get("executed_pcs") or ())


def _candidate(row: Mapping[str, Any], expected_outcome: str, purposes: Sequence[str]) -> Dict[str, Any] | None:
    keys = _keys_from_row(row)
    if not keys:
        return None
    signature = result_signature(row, expected_outcome)
    outcome = result_outcome(row, expected_outcome)
    candidate = {
        "id": entry_id(keys),
        "keys": keys,
        "signature": signature,
        "signature_version": SIGNATURE_VERSION,
        "state_identity": str((row.get("recovery_state_search") or {}).get("state_identity") or ""),
        "purposes": sorted(set(purposes)),
        "last_outcome": outcome,
        "last_classification": "new",
        "not_found_runs": 0,
        "ever_passed": outcome == "pass",
        "pass_streak": 1 if outcome == "pass" else 0,
        "failure_streak": 1 if outcome == "fail" else 0,
    }
    coverage = _coverage_contribution(row)
    if coverage:
        candidate["coverage_signature"] = digest(sorted(str(item) for item in coverage))
    return candidate


def discovery_candidates_with_stats(
    rows: Sequence[Mapping[str, Any]], expected_outcome: str = "success"
) -> tuple[List[Dict[str, Any]], int]:
    """Select failures, first recovery coverage, and outcome-band boundaries.

    Returns ``(candidates, candidates_without_keys)``, where
    ``candidates_without_keys`` counts selected rows that were dropped because
    their cuts lacked DWARF call-context keys.
    """
    search_rows = [
        row for row in rows
        if isinstance(row.get("recovery_state_search"), dict)
        and not row.get("corpus_replay_step")
        and not result_is_incomplete_replay(row)
    ]
    purposes: Dict[int, set[str]] = {id(row): set() for row in search_rows}
    failure_representatives = set()
    coverage_representatives = set()
    for row in search_rows:
        if result_outcome(row, expected_outcome) == "fail":
            key = (canonical(result_signature(row, expected_outcome)),
                   str((row.get("recovery_state_search") or {}).get("state_identity") or ""))
            if key not in failure_representatives:
                failure_representatives.add(key)
                purposes[id(row)].add("failure")
        contribution = _coverage_contribution(row)
        if contribution:
            coverage_key = digest(sorted(str(item) for item in contribution))
            if coverage_key not in coverage_representatives:
                coverage_representatives.add(coverage_key)
                purposes[id(row)].add("new_coverage")

    # A band is local to its parent chain and operation kind. Trace sequence is
    # the only index domain that is contiguous across interleaved writes/erases.
    ordered = sorted(search_rows, key=lambda row: (
        canonical(((row.get("recovery_state_search") or {}).get("chain") or {}).get("cuts", [])[:-1]),
        (((row.get("recovery_state_search") or {}).get("chain") or {}).get("cuts") or [{}])[-1].get("operation", ""),
        int((((row.get("recovery_state_search") or {}).get("chain") or {}).get("cuts") or [{}])[-1].get("trace_sequence", -1)),
    ))
    bands: List[List[Mapping[str, Any]]] = []
    for row in ordered:
        cuts = ((row.get("recovery_state_search") or {}).get("chain") or {}).get("cuts") or []
        if not cuts:
            continue
        band_key = (canonical(cuts[:-1]), cuts[-1].get("operation"), result_outcome(row, expected_outcome))
        sequence = int(cuts[-1].get("trace_sequence", -1))
        if bands:
            previous = bands[-1][-1]
            prior_cuts = ((previous.get("recovery_state_search") or {}).get("chain") or {}).get("cuts") or []
            prior_key = (canonical(prior_cuts[:-1]), prior_cuts[-1].get("operation"),
                         result_outcome(previous, expected_outcome))
            prior_sequence = int(prior_cuts[-1].get("trace_sequence", -1))
            if band_key == prior_key and sequence == prior_sequence + 1:
                bands[-1].append(row)
                continue
        bands.append([row])
    for band in bands:
        purposes[id(band[0])].add("boundary")
        purposes[id(band[-1])].add("boundary")

    candidates = []
    candidates_without_keys = 0
    for row in search_rows:
        if purposes[id(row)]:
            item = _candidate(row, expected_outcome, sorted(purposes[id(row)]))
            if item:
                candidates.append(item)
            else:
                candidates_without_keys += 1
    return sorted(candidates, key=lambda item: item["id"]), candidates_without_keys


def discovery_candidates(rows: Sequence[Mapping[str, Any]], expected_outcome: str = "success") -> List[Dict[str, Any]]:
    """Select failures, first recovery coverage, and outcome-band boundaries."""
    candidates, _ = discovery_candidates_with_stats(rows, expected_outcome=expected_outcome)
    return candidates


# Transient marker for entries that the size limit must keep. It is set on
# base entries whose purposes include a protected purpose, follows them
# through re-keying and deduplication, and is removed before output.
_SIZE_PROTECTED = "_size_protected"
_SIZE_PROTECTED_PURPOSES = frozenset({"seed", "boundary"})


def _merge_candidate(existing: MutableMapping[str, Any], candidate: Mapping[str, Any]) -> None:
    if candidate.get(_SIZE_PROTECTED):
        existing[_SIZE_PROTECTED] = True
    seeds = _entry_seed_ids(existing) | _entry_seed_ids(candidate)
    existing["purposes"] = sorted(set(existing.get("purposes") or ()) | set(candidate.get("purposes") or ()))
    if seeds and existing.get("keys"):
        existing["seed_ids"] = sorted(seeds)
    if candidate.get("coverage_signature") and not existing.get("coverage_signature"):
        existing["coverage_signature"] = candidate["coverage_signature"]
    cand_gen = int(candidate.get("last_replayed_generation", 0) or 0)
    exist_gen = int(existing.get("last_replayed_generation", 0) or 0)
    if max(cand_gen, exist_gen) > 0:
        existing["last_replayed_generation"] = max(cand_gen, exist_gen)


def _deduplicate_contributions(values: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Keep one stable entry for each signature/state or coverage contribution."""
    groups: List[Dict[str, Any]] = []
    owners: Dict[tuple[str, str], int] = {}
    for raw in sorted(values, key=lambda item: str(item.get("id") or "")):
        entry = copy.deepcopy(dict(raw))
        contribution_keys = []
        signature = entry.get("signature")
        state_identity = str(entry.get("state_identity") or "")
        if signature and state_identity:
            contribution_keys.append(("result", digest([signature, state_identity])))
        if (
            entry.get("coverage_signature")
            and entry.get("last_outcome") != "fail"
            and "failure" not in set(entry.get("purposes") or ())
        ):
            contribution_keys.append(("coverage", str(entry["coverage_signature"])))
        matches = sorted({owners[key] for key in contribution_keys if key in owners})
        if not matches:
            group_index = len(groups)
            groups.append(entry)
        else:
            group_index = matches[0]
            target = groups[group_index]
            _merge_candidate(target, entry)
            target["ever_passed"] = bool(target.get("ever_passed")) or bool(
                entry.get("ever_passed")
            )
            for field in ("pass_streak", "failure_streak"):
                target[field] = max(int(target.get(field, 0)), int(entry.get(field, 0)))
            # One entry can bridge a result and coverage group. Fold every
            # matching group into the first and redirect its contribution keys.
            for duplicate_index in reversed(matches[1:]):
                duplicate = groups[duplicate_index]
                _merge_candidate(target, duplicate)
                target["ever_passed"] = bool(target.get("ever_passed")) or bool(
                    duplicate.get("ever_passed")
                )
                for field in ("pass_streak", "failure_streak"):
                    target[field] = max(
                        int(target.get(field, 0)), int(duplicate.get(field, 0))
                    )
                groups[duplicate_index] = {}
                for key, owner in list(owners.items()):
                    if owner == duplicate_index:
                        owners[key] = group_index
        for key in contribution_keys:
            owners[key] = group_index
    return [entry for entry in groups if entry]


def _entry_cut_count(entry: Mapping[str, Any]) -> Optional[int]:
    for field in ("keys", "point_ids"):
        cuts = entry.get(field)
        if isinstance(cuts, (list, tuple)):
            return len(cuts)
    return None


def _entry_cut_counts(entries: Sequence[Mapping[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for entry in entries or ():
        if not isinstance(entry, Mapping) or not entry.get("id"):
            continue
        count = _entry_cut_count(entry)
        if count is not None:
            counts[str(entry["id"])] = count
    return counts


def _completed_replay_keys(
    record: Mapping[str, Any], expected_cut_count: Optional[int] = None
) -> Any:
    """Return re-keying evidence only for a complete, successful replay."""
    if record.get("status") != "replayed":
        return None
    resolved_keys = record.get("resolved_keys")
    if not resolved_keys:
        return None
    resolutions = record.get("resolutions")
    if expected_cut_count is not None:
        if (
            not isinstance(resolutions, list)
            or len(resolutions) != expected_cut_count
            or len(resolved_keys) != expected_cut_count
            or any(not isinstance(item, Mapping) for item in resolutions)
        ):
            return None
    elif "resolutions" in record and (
        not isinstance(resolutions, (list, tuple))
        or len(resolved_keys) != len(resolutions)
    ):
        return None
    return resolved_keys


def _resolutions_are_group_size_only(resolutions: Sequence[Any]) -> bool:
    """Return True when every non-exact resolution differs only in ``group_size``."""
    if not resolutions:
        return False
    saw_approximate = False
    for resolution in resolutions:
        if not isinstance(resolution, Mapping):
            return False
        status = resolution.get("status")
        if status == "exact":
            continue
        if status == "approximate":
            diffs = {str(item) for item in (resolution.get("differences") or ())}
            if diffs != {"group_size"}:
                return False
            saw_approximate = True
        else:
            return False
    return saw_approximate


def _is_group_size_only_resolution(
    resolutions: Sequence[Any],
    committed_keys: Sequence[Mapping[str, Any]],
    observed_keys: Optional[Sequence[Mapping[str, Any]]],
) -> bool:
    """Return True when every approximate cut differs only in ``group_size``."""
    if not resolutions or not committed_keys or not observed_keys:
        return False
    if len(committed_keys) != len(observed_keys) or len(resolutions) != len(committed_keys):
        return False
    saw_approximate = False
    for resolution, recorded, observed in zip(resolutions, committed_keys, observed_keys):
        if not isinstance(resolution, Mapping):
            return False
        status = resolution.get("status")
        if status == "exact":
            pass
        elif status == "approximate":
            diffs = {str(item) for item in (resolution.get("differences") or ())}
            if diffs != {"group_size"}:
                return False
            old_size = recorded.get("group_size_hint")
            new_size = observed.get("group_size_hint")
            if (
                type(old_size) is not int
                or old_size < 1
                or type(new_size) is not int
                or new_size < 1
                or old_size == new_size
            ):
                return False
            saw_approximate = True
        else:
            return False
        if cut_identity(recorded) != cut_identity(observed):
            return False
        if (
            "call_chain_occurrence_hint" in recorded
            and recorded.get("call_chain_occurrence_hint")
            != observed.get("call_chain_occurrence_hint")
        ):
            return False
    return saw_approximate


def update_corpus(corpus: Mapping[str, Any], rows: Sequence[Mapping[str, Any]],
                  replay_records: Sequence[Mapping[str, Any]], *, expected_outcome: str = "success",
                  retain_not_found_runs: int = 3, max_entries: int = 1000,
                  refuse_protected_overflow: bool = True,
                  exact_replay_keys_only: bool = False) -> tuple[Dict[str, Any], Dict[str, Any]]:
    """Apply replay results and discoveries to a corpus.

    Base entries whose purposes include ``seed`` or ``boundary`` are kept
    under ``max_entries`` like outcome-signature owners. When those protected
    entries cannot fit, the update raises ``ChainCorpusError`` and retires
    nothing, unless ``refuse_protected_overflow`` is false, in which case the
    protected entries are all kept above the limit.
    """
    updated = normalize_corpus(dict(corpus))
    active = {entry["id"]: copy.deepcopy(entry) for entry in updated["entries"]}
    committed_active = copy.deepcopy(active)
    input_active_ids = set(active)
    retired_history = {
        entry["id"]: copy.deepcopy(entry) for entry in updated["retired"]
    }
    for entry in active.values():
        if _SIZE_PROTECTED_PURPOSES.intersection(entry["purposes"]) or entry.get("ever_passed"):
            entry[_SIZE_PROTECTED] = True
    newly_retired: Dict[str, Dict[str, Any]] = {}
    prior_replay_gen = int(updated.get("replay_generation", 0) or 0)
    has_attempted_replay = any(
        record.get("status") in {"replayed", "not_found"}
        for record in replay_records
    )
    has_deferred_replay = any(
        record.get("status") in {"deferred", "budget_exhausted"}
        for record in replay_records
    )
    next_replay_gen = (
        prior_replay_gen + 1
        if has_attempted_replay and (prior_replay_gen > 0 or has_deferred_replay)
        else prior_replay_gen
    )
    stamp_replay_gen = (
        next_replay_gen
        if has_attempted_replay and next_replay_gen > prior_replay_gen
        else 0
    )
    rows_by_entry: Dict[str, List[Mapping[str, Any]]] = {}
    for row in rows:
        replay = row.get("corpus_replay")
        if not isinstance(replay, dict) or replay.get("final") is not True:
            continue
        rows_by_entry.setdefault(str(replay.get("entry_id")), []).append(row)
    classifications: Dict[str, int] = {}
    details = []
    completed_updates: Dict[str, List[Dict[str, Any]]] = {}
    rekeyed_sources: set[str] = set()
    rekeyed_map: Dict[str, str] = {}
    group_size_refreshed: Dict[str, List[Dict[str, Any]]] = {}
    retained_replay_row_ids: set[int] = set()
    for record in replay_records:
        entry_id_value = str(record.get("entry_id") or "")
        committed_entry = committed_active.get(entry_id_value)
        if committed_entry is None:
            continue
        if record.get("status") in {
            "deferred", "budget_exhausted", "plan_requires_recovery_trace"
        }:
            # A replay budget made no complete observation for this entry.
            # Keep its committed identity and all historical fields unchanged.
            if (
                record.get("status") == "budget_exhausted"
                and record.get("reason") == POINT_BUDGET_REPLAY_REASON
            ):
                # A replay boot before the last cut was cut off by the point
                # budget, so the later cuts were never resolved. That is an
                # incomplete replay, not evidence that a cut is gone.
                classification = "incomplete_replay"
                classifications[classification] = classifications.get(
                    classification, 0
                ) + 1
                details.append({
                    "entry_id": entry_id_value,
                    "classification": classification,
                    "previous_outcome": record.get("previous_outcome"),
                    "current_outcome": "incomplete",
                    "reason": POINT_BUDGET_REPLAY_REASON,
                    "resolutions": copy.deepcopy(record.get("resolutions") or []),
                })
            continue
        resolutions = copy.deepcopy(record.get("resolutions") or [])
        entry = active.get(entry_id_value)
        if entry is None:
            continue
        if record.get("status") == "not_found":
            entry["last_resolution"] = resolutions
            entry["not_found_runs"] = int(entry.get("not_found_runs", 0)) + 1
            if stamp_replay_gen > 0:
                entry["last_replayed_generation"] = stamp_replay_gen
            is_protected = bool(
                _SIZE_PROTECTED_PURPOSES.intersection(entry.get("purposes") or ())
            )
            classification = "not_found"
            detail: Dict[str, Any] = {
                "entry_id": entry_id_value,
                "classification": classification,
                "resolutions": resolutions,
                "key": record.get("key"),
            }
            if is_protected:
                detail["protected"] = True
            elif entry["not_found_runs"] > retain_not_found_runs:
                entry["retired_reason"] = "not_found_for_{}_runs".format(entry["not_found_runs"])
                entry.pop(_SIZE_PROTECTED, None)
                entry.pop("last_replayed_generation", None)
                newly_retired[entry_id_value] = entry
                del active[entry_id_value]
                classification = "retired_not_found"
                detail["classification"] = classification
            classifications[classification] = classifications.get(classification, 0) + 1
            details.append(detail)
            continue
        resolved_keys = _completed_replay_keys(
            record, _entry_cut_count(committed_entry)
        )
        row = next((
            candidate
            for candidate in reversed(rows_by_entry.get(entry_id_value, ()))
            if resolved_keys is not None
            and _keys_from_row(candidate) == resolved_keys
        ), None)
        if resolved_keys is None or row is None:
            # A replay outcome belongs to the complete ordered chain that the
            # resolver recorded. A prefix or otherwise different final row is
            # not evidence about the committed entry.
            continue
        outcome = result_outcome(row, expected_outcome)
        if outcome == "incomplete":
            # A timed-out, invalidated, skipped, or infrastructure-failed replay
            # carries no terminal pass/fail verdict. Leave committed history and
            # ever_passed untouched and report the replay as incomplete.
            entry = copy.deepcopy(committed_entry)
            if (
                _SIZE_PROTECTED_PURPOSES.intersection(
                    committed_entry.get("purposes") or ()
                )
                or committed_entry.get("ever_passed")
            ):
                entry[_SIZE_PROTECTED] = True
            retained_replay_row_ids.add(id(row))
            completed_updates.setdefault(entry_id_value, []).append(entry)
            classification = "incomplete_replay"
            classifications[classification] = classifications.get(
                classification, 0
            ) + 1
            details.append({
                "entry_id": entry_id_value,
                "classification": classification,
                "previous_outcome": record.get("previous_outcome"),
                "current_outcome": outcome,
                "resolutions": resolutions,
            })
            continue
        signature = result_signature(row, expected_outcome)
        observed_resolved_keys = resolved_keys
        all_exact = bool(resolutions) and all(
            isinstance(resolution, Mapping)
            and resolution.get("status") == "exact"
            for resolution in resolutions
        )
        group_size_only = (
            not all_exact
            and _is_group_size_only_resolution(
                resolutions,
                committed_entry.get("keys") or (),
                observed_resolved_keys,
            )
        )
        if exact_replay_keys_only and resolved_keys and not (all_exact or group_size_only):
            # Replay-only refreshes may record approximate outcomes, but they
            # must never move a committed cut while trying to add stability
            # hints. A later ordinary search can still re-key that evidence.
            resolved_keys = None
        target_id = entry_id(resolved_keys) if resolved_keys else entry_id_value
        committed_is_protected = bool(
            _SIZE_PROTECTED_PURPOSES.intersection(
                committed_entry.get("purposes") or ()
            )
            or committed_entry.get("ever_passed")
        )
        if (
            target_id != entry_id_value
            and (committed_is_protected or bool(committed_entry.get("keys")))
            and not all_exact
        ):
            # Approximate resolution is evidence for an explicit supersession,
            # not permission to silently move committed keys to new identities.
            resolved_keys = None
            target_id = entry_id_value
        retained_original_keys = (
            bool(resolutions)
            and not (all_exact or group_size_only)
            and target_id == entry_id_value
        )
        if retained_original_keys:
            # Grade the approximate replay against committed history so
            # regression/different-failure policies still fire, while keeping
            # the original entry's keys and committed history unpoisoned.
            entry = copy.deepcopy(committed_entry)
            entry["last_resolution"] = resolutions
            if committed_is_protected:
                entry[_SIZE_PROTECTED] = True
            retained_replay_row_ids.add(id(row))
            if stamp_replay_gen > 0:
                entry["last_replayed_generation"] = stamp_replay_gen
            completed_updates.setdefault(target_id, []).append(entry)
            classification = replay_classification(
                committed_entry,
                outcome,
                signature,
                current_row=row,
                expected_outcome=expected_outcome,
            )
            classifications[classification] = classifications.get(
                classification, 0
            ) + 1
            details.append({
                "entry_id": entry_id_value,
                "classification": classification,
                "approximate": True,
                "previous_outcome": record.get("previous_outcome"),
                "current_outcome": outcome,
                "resolutions": resolutions,
            })
            continue
        recorded_entry = (
            committed_active.get(target_id) or retired_history.get(target_id)
        )
        history = recorded_entry or committed_entry
        classification = replay_classification(
            history,
            outcome,
            signature,
            current_row=row,
            expected_outcome=expected_outcome,
        )
        if recorded_entry is not None:
            resolved = copy.deepcopy(recorded_entry)
            for field in _RETIREMENT_FIELDS:
                resolved.pop(field, None)
            _merge_candidate(resolved, committed_entry)
            entry = resolved
        else:
            entry = copy.deepcopy(committed_entry)
        entry["last_resolution"] = resolutions
        entry["signature"] = signature
        entry["signature_version"] = SIGNATURE_VERSION
        entry["last_outcome"] = outcome
        entry["last_classification"] = classification
        entry["not_found_runs"] = 0
        entry["ever_passed"] = bool(history.get("ever_passed")) or outcome == "pass"
        entry["pass_streak"] = int(history.get("pass_streak", 0)) + 1 if outcome == "pass" else 0
        entry["failure_streak"] = int(history.get("failure_streak", 0)) + 1 if outcome == "fail" else 0
        if (
            _SIZE_PROTECTED_PURPOSES.intersection(entry.get("purposes") or ())
            or entry["ever_passed"]
        ):
            entry[_SIZE_PROTECTED] = True
        if resolved_keys:
            seeds = _entry_seed_ids(entry)
            if target_id != entry_id_value:
                if recorded_entry is None:
                    entry["keys"] = copy.deepcopy(resolved_keys)
                    entry["id"] = target_id
                entry.pop("point_ids", None)
                if seeds:
                    entry["seed_ids"] = sorted(seeds)
                rekeyed_sources.add(entry_id_value)
                rekeyed_map[entry_id_value] = target_id
                entry_id_value = target_id
            elif (
                len(resolved_keys) == len(entry.get("keys") or ())
                and all(
                    cut_identity(recorded) == cut_identity(observed)
                    for recorded, observed in zip(entry["keys"], resolved_keys)
                )
                and (all_exact or group_size_only)
            ):
                # Exact replay (or a group_size-only replay whose identities
                # and per-chain occurrences are unchanged) may enrich an older
                # key with non-identity hints and refresh group_size_hint.
                enriched_keys = copy.deepcopy(entry["keys"])
                cut_changes = []
                for cut_index, (recorded, observed) in enumerate(
                    zip(enriched_keys, resolved_keys)
                ):
                    old_size = recorded.get("group_size_hint")
                    if "group_size_hint" in observed:
                        new_size = copy.deepcopy(observed["group_size_hint"])
                        if (
                            group_size_only
                            and type(old_size) is int
                            and type(new_size) is int
                            and old_size != new_size
                        ):
                            cut_changes.append({
                                "cut_index": cut_index,
                                "old_group_size": old_size,
                                "new_group_size": new_size,
                            })
                        recorded["group_size_hint"] = new_size
                    if (
                        "call_chain_occurrence_hint" not in recorded
                        and "call_chain_occurrence_hint" in observed
                    ):
                        recorded["call_chain_occurrence_hint"] = copy.deepcopy(
                            observed["call_chain_occurrence_hint"]
                        )
                entry["keys"] = enriched_keys
                if cut_changes:
                    group_size_refreshed[entry_id_value] = cut_changes
        if stamp_replay_gen > 0:
            entry["last_replayed_generation"] = stamp_replay_gen
        completed_updates.setdefault(target_id, []).append(entry)
        classifications[classification] = classifications.get(classification, 0) + 1
        details.append({"entry_id": entry_id_value, "classification": classification,
                        "previous_outcome": record.get("previous_outcome"),
                        "current_outcome": outcome, "resolutions": resolutions})

    for source_id in rekeyed_sources:
        active.pop(source_id, None)
    for target_id, candidates in sorted(completed_updates.items()):
        # Several committed entries can replay to the same stable chain in one
        # run. Classify every observation against committed history above, then
        # choose one deterministic result: a failure wins over a pass, and
        # canonical evidence breaks ties. Aliases and protected purposes from
        # every observation still accumulate on the one stored entry.
        winner = copy.deepcopy(max(
            candidates,
            key=lambda candidate: (
                candidate.get("last_outcome") == "fail",
                canonical(candidate),
            ),
        ))
        for candidate in candidates:
            _merge_candidate(winner, candidate)
        winner["ever_passed"] = any(
            bool(candidate.get("ever_passed")) for candidate in candidates
        )
        active[target_id] = winner

    discovery_rows = [
        row for row in rows if id(row) not in retained_replay_row_ids
    ]
    revived_from_retired: Dict[str, tuple[Dict[str, Any], str, str]] = {}
    for candidate in discovery_candidates(discovery_rows, expected_outcome):
        previous = active.get(candidate["id"])
        if previous is None:
            retired_prev = retired_history.get(candidate["id"])
            if retired_prev is not None:
                revived = copy.deepcopy(candidate)
                _merge_candidate(revived, retired_prev)
                for field in _RETIREMENT_FIELDS:
                    revived.pop(field, None)
                revived["not_found_runs"] = 0
                prev_ever_passed = bool(retired_prev.get("ever_passed"))
                cand_outcome = str(candidate.get("last_outcome") or "")
                cand_signature = candidate.get("signature")
                revived["ever_passed"] = prev_ever_passed or (cand_outcome == "pass")
                if cand_outcome == "fail":
                    revived["pass_streak"] = 0
                    revived["failure_streak"] = int(retired_prev.get("failure_streak", 0)) + 1
                elif cand_outcome == "pass":
                    revived["failure_streak"] = 0
                    revived["pass_streak"] = max(int(retired_prev.get("pass_streak", 0)), 1)
                classification = replay_classification(
                    retired_prev, cand_outcome, cand_signature
                )
                if prev_ever_passed and cand_outcome == "fail":
                    revived[_SIZE_PROTECTED] = True
                revived_from_retired[revived["id"]] = (
                    retired_prev,
                    classification,
                    cand_outcome,
                )
                active[revived["id"]] = revived
            else:
                active[candidate["id"]] = candidate
        else:
            _merge_candidate(previous, candidate)

    # Failure signatures, seeds and boundary entries already in the corpus are
    # protected. Remaining entries are kept in stable regression-first order
    # until the configured bound is reached.
    values = _deduplicate_contributions(list(active.values()))
    signature_owner = {}
    for entry in sorted(values, key=lambda item: item["id"]):
        if not entry.get("signature"):
            continue
        sig = canonical(entry["signature"])
        signature_owner.setdefault(sig, entry["id"])
    purpose_protected = set()
    for entry in values:
        if entry.pop(_SIZE_PROTECTED, False):
            purpose_protected.add(entry["id"])
    protected_ids = set(signature_owner.values()) | purpose_protected
    by_value_id = {entry["id"]: entry for entry in values}
    new_failure_owners = sorted(
        entry_id_value
        for entry_id_value in set(signature_owner.values()) - input_active_ids
        if by_value_id[entry_id_value].get("last_outcome") == "fail"
    )
    displaced_by_failure: Dict[str, str] = {}
    overflow = max(0, len(protected_ids) - max_entries)
    if overflow and new_failure_owners:
        displaceable = [
            entry
            for entry in reversed(replay_order(values))
            if entry["id"] in input_active_ids
            and entry["id"] in protected_ids
            and "boundary" in set(entry.get("purposes") or ())
            and "seed" not in set(entry.get("purposes") or ())
            and entry.get("last_outcome") != "fail"
        ]
        for index, entry in enumerate(
            displaceable[:min(overflow, len(new_failure_owners))]
        ):
            protected_ids.remove(entry["id"])
            displaced_by_failure[entry["id"]] = new_failure_owners[
                index % len(new_failure_owners)
            ]
    protected_breakdown = {key: 0 for key in CORPUS_PROTECTED_BREAKDOWN_KEYS}
    failure_owner_ids = set(signature_owner.values()) & protected_ids
    for chain_id in protected_ids:
        entry = by_value_id[chain_id]
        purposes = set(entry.get("purposes") or ())
        if chain_id in failure_owner_ids and entry.get("last_outcome") == "fail":
            bucket = "failure_owners"
        elif "seed" in purposes:
            bucket = "seeds"
        elif "boundary" in purposes:
            bucket = "boundaries"
        else:
            bucket = "history"
        protected_breakdown[bucket] += 1
    if refuse_protected_overflow and len(protected_ids) > max_entries:
        raise CorpusSizeLimitError(
            len(protected_ids), max_entries,
            corpus_summary(
                updated["entries"], classifications, details,
                new_ids={entry["id"] for entry in values} - input_active_ids,
            ),
            protected_breakdown,
        )
    keep = []
    ordered_values = replay_order(values)
    for entry in ordered_values:
        if entry["id"] in protected_ids:
            keep.append(entry)
    for entry in ordered_values:
        if entry["id"] in protected_ids:
            continue
        if len(keep) >= max_entries:
            break
        keep.append(entry)
    kept_ids = {entry["id"] for entry in keep}
    for entry in keep:
        revived_info = revived_from_retired.get(entry["id"])
        if revived_info is not None:
            retired_prev, classification, cand_outcome = revived_info
            entry["last_classification"] = classification
            classifications[classification] = classifications.get(classification, 0) + 1
            details.append({
                "entry_id": entry["id"],
                "classification": classification,
                "previous_outcome": retired_prev.get("last_outcome"),
                "current_outcome": cand_outcome,
                "revived_from_retired": True,
            })
    for entry in values:
        if entry["id"] not in kept_ids:
            dropped = copy.deepcopy(entry)
            dropped.pop("last_replayed_generation", None)
            if entry["id"] in displaced_by_failure:
                dropped["retired_reason"] = "displaced_by_failure"
                dropped["displaced_by"] = displaced_by_failure[entry["id"]]
            else:
                dropped["retired_reason"] = "corpus_size_limit"
            newly_retired[entry["id"]] = dropped
    retired = {entry["id"]: entry for entry in updated["retired"]} | newly_retired
    result = {
        "schema_version": SCHEMA_VERSION,
        "entries": sorted(keep, key=lambda item: item["id"]),
        "retired": [retired[chain_id] for chain_id in sorted(retired.keys() - kept_ids)],
    }
    if next_replay_gen > 0:
        result["replay_generation"] = next_replay_gen
    rekeyed_targets = {
        dst for src, dst in rekeyed_map.items() if dst in kept_ids and src != dst
    }
    summary = corpus_summary(
        result["entries"], classifications, details,
        new_ids=kept_ids - input_active_ids,
    )
    summary["discoveries"] = sorted(kept_ids - input_active_ids - rekeyed_targets)
    summary["rekeyed"] = [
        {"from_entry_id": src, "entry_id": dst}
        for src, dst in sorted(rekeyed_map.items())
        if dst in kept_ids and src != dst
    ]
    summary["group_size_refreshed"] = [
        {"entry_id": chain_id, "cuts": group_size_refreshed[chain_id]}
        for chain_id in sorted(group_size_refreshed)
        if chain_id in kept_ids
    ]
    retirement_ids = sorted(newly_retired.keys() - kept_ids)
    if retirement_ids:
        summary["retired"] = [
            {
                "entry_id": chain_id,
                "reason": newly_retired[chain_id]["retired_reason"],
                "purposes": newly_retired[chain_id]["purposes"],
            }
            for chain_id in retirement_ids
        ]
    if displaced_by_failure:
        summary["displaced_by_failure"] = [
            {
                "entry_id": chain_id,
                "failure_entry_id": displaced_by_failure[chain_id],
            }
            for chain_id in sorted(displaced_by_failure)
            if chain_id in retirement_ids
        ]
    return result, summary


def corpus_summary(entries, classifications=None, details=(), *, new_ids=()):
    classifications = classifications or {}
    return {
        "known_failing": sum(1 for entry in entries if entry.get("last_outcome") == "fail"),
        "fixed": classifications.get("now_passes", 0),
        "regressed": classifications.get("fails_again_after_passing", 0),
        "new": len(set(new_ids)),
        "not_found": classifications.get("not_found", 0) + classifications.get("retired_not_found", 0),
        "incomplete": classifications.get("incomplete_replay", 0),
        "classifications": dict(sorted(classifications.items())),
        "entries": list(details),
    }


def replay_record_coverage_issues(
    records: Sequence[Mapping[str, Any]] = (),
    *,
    entry_cut_counts: Mapping[str, Any] | None = None,
    entries: Sequence[Mapping[str, Any]] = (),
) -> List[Dict[str, Any]]:
    """Verify every active entry has exactly one replay record on a replaying shard."""
    expected_ids: set[str] = set()
    if isinstance(entry_cut_counts, Mapping):
        for eid in entry_cut_counts:
            text = str(eid or "")
            if text:
                expected_ids.add(text)
    for entry in entries or ():
        if isinstance(entry, Mapping) and entry.get("id"):
            expected_ids.add(str(entry["id"]))

    counts: Dict[str, int] = {}
    for record in records or ():
        if not isinstance(record, Mapping):
            continue
        if record.get("replayed_here") is False:
            continue
        eid = str(record.get("entry_id") or "")
        if eid:
            counts[eid] = counts.get(eid, 0) + 1

    issues: List[Dict[str, Any]] = []
    candidate_ids = sorted(
        expected_ids | {eid for eid, count in counts.items() if count > 1}
    )
    for eid in candidate_ids:
        count = counts.get(eid, 0)
        if eid in expected_ids and count == 0:
            issues.append({
                "rule": "missing_replay_record",
                "entry_ids": [eid],
                "reason": "entry {} has no replay record".format(eid),
            })
        elif count > 1:
            issues.append({
                "rule": "duplicate_replay_record",
                "entry_ids": [eid],
                "reason": "entry {} has {} replay records".format(eid, count),
            })
    return issues


def corpus_policy_refusals(
    summary, policy, records=(), entries=(), entry_cut_counts=None,
    replayed_here=None,
):
    classifications = summary["classifications"]
    refusals = []
    detail_entries = [
        item for item in (summary.get("entries") or ())
        if isinstance(item, Mapping)
    ]
    if policy.get("error_on_regression") and classifications.get("fails_again_after_passing"):
        regressed_ids = sorted({
            str(item["entry_id"])
            for item in detail_entries
            if item.get("classification") == "fails_again_after_passing"
            and item.get("entry_id")
        })
        refusals.append({
            "rule": "error_on_regression",
            "entry_ids": regressed_ids,
            "reason": "fails again after passing",
        })
    if policy.get("error_on_different_failure") and classifications.get("fails_differently"):
        diff_ids = sorted({
            str(item["entry_id"])
            for item in detail_entries
            if item.get("classification") == "fails_differently"
            and item.get("entry_id")
        })
        refusals.append({
            "rule": "error_on_different_failure",
            "entry_ids": diff_ids,
            "reason": "fails differently",
        })
    records = list(records or ())
    non_replaying_shard = (
        replayed_here is False
        or (isinstance(summary, Mapping) and summary.get("replayed_here") is False)
        or (
            bool(records)
            and all(
                isinstance(record, Mapping) and record.get("replayed_here") is False
                for record in records
            )
        )
    )
    if (
        not non_replaying_shard
        and (policy.get("error_on_deferred") or policy.get("error_on_not_found"))
    ):
        refusals.extend(
            replay_record_coverage_issues(
                records,
                entry_cut_counts=entry_cut_counts,
                entries=entries,
            )
        )
    if policy.get("error_on_not_found"):
        entry_ids = sorted({
            str(record.get("entry_id")) for record in records
            if record.get("status") == "not_found" and record.get("entry_id")
        })
        if entry_ids:
            refusals.append({
                "rule": "error_on_not_found",
                "entry_ids": entry_ids,
                "reason": "not found: " + ", ".join(entry_ids),
            })
    if policy.get("error_on_deferred"):
        entry_ids = sorted({
            str(record.get("entry_id")) for record in records
            if record.get("replayed_here") is not False
            and record.get("status") not in {"replayed", "not_found"}
            and record.get("entry_id")
        })
        if entry_ids:
            refusals.append({
                "rule": "error_on_deferred",
                "entry_ids": entry_ids,
                "reason": "deferred: " + ", ".join(entry_ids),
            })
    if not policy.get("allow_incomplete_replay"):
        plan_trace_ids = sorted({
            str(record.get("entry_id")) for record in records
            if record.get("replayed_here") is not False
            and record.get("status") == "plan_requires_recovery_trace"
            and record.get("entry_id")
        })
        if plan_trace_ids and not any(
            item.get("rule") == "error_on_deferred"
            and set(plan_trace_ids).issubset(set(item.get("entry_ids") or ()))
            for item in refusals
        ):
            refusals.append({
                "rule": "plan_requires_recovery_trace",
                "entry_ids": plan_trace_ids,
                "reason": "plan_requires_recovery_trace: " + ", ".join(plan_trace_ids),
            })
        unknown_incomplete_ids = sorted({
            str(record.get("entry_id")) for record in records
            if record.get("replayed_here") is not False
            and record.get("status") not in {
                "replayed", "not_found", "deferred", "budget_exhausted",
                "plan_requires_recovery_trace",
            }
            and record.get("entry_id")
        })
        if unknown_incomplete_ids:
            refusals.append({
                "rule": "incomplete_replay_status",
                "entry_ids": unknown_incomplete_ids,
                "reason": "incomplete replay status: " + ", ".join(unknown_incomplete_ids),
            })
    if policy.get("error_on_approximate"):
        accept_group_size = bool(policy.get("accept_group_size_change"))
        entries_by_id = {
            str(entry["id"]): entry
            for entry in (entries or ())
            if isinstance(entry, Mapping) and entry.get("id")
        }
        approximate_detail_ids = {
            str(item["entry_id"])
            for item in detail_entries
            if item.get("approximate") is True and item.get("entry_id")
        }
        expected_counts = dict(entry_cut_counts or {})
        expected_counts.update(_entry_cut_counts(entries))
        approximate_ids = []
        incomplete = []
        for record in records:
            entry_id_value = str(record.get("entry_id") or "")
            if (
                record.get("status") != "replayed"
                or not entry_id_value
                or record.get("replayed_here") is False
            ):
                continue
            resolutions = record.get("resolutions")
            expected = expected_counts.get(entry_id_value)
            if expected is not None:
                resolved_count = (
                    sum(isinstance(item, Mapping) for item in resolutions)
                    if isinstance(resolutions, list)
                    else 0
                )
                if (
                    not isinstance(resolutions, list)
                    or len(resolutions) != expected
                    or resolved_count != expected
                ):
                    incomplete.append(
                        "{} ({} of {} cuts resolved)".format(
                            entry_id_value, resolved_count, expected
                        )
                    )
                    continue
            if any(
                not isinstance(resolution, Mapping)
                or resolution.get("status") != "exact"
                for resolution in (resolutions or ())
            ):
                if accept_group_size and _is_accepted_group_size_change(
                    record,
                    entries_by_id.get(entry_id_value),
                    expected,
                    approximate_detail_ids,
                ):
                    continue
                approximate_ids.append(entry_id_value)
        if incomplete:
            refusals.append({
                "rule": "error_on_approximate",
                "entry_ids": sorted({
                    item.split(" ", 1)[0] for item in incomplete
                }),
                "reason": "incomplete resolution: " + ", ".join(sorted(incomplete)),
            })
        if approximate_ids:
            entry_ids = sorted(set(approximate_ids))
            refusals.append({
                "rule": "error_on_approximate",
                "entry_ids": entry_ids,
                "reason": "approximate resolution: " + ", ".join(entry_ids),
            })
    return refusals


def _is_accepted_group_size_change(
    record: Mapping[str, Any],
    committed: Mapping[str, Any] | None,
    expected_cut_count: Optional[int],
    approximate_detail_ids: Iterable[str],
) -> bool:
    """Return True when ``accept_group_size_change`` accepts this replay as exact.

    With the committed entry, every non-exact cut must differ from its
    committed key only in ``group_size``.  Without it (a merged shard report
    carries no committed keys), the replay must not be one the update graded
    as approximate, and its resolutions must name ``group_size`` alone.
    """
    resolutions = record.get("resolutions") or ()
    if committed is not None:
        return _is_group_size_only_resolution(
            resolutions,
            committed.get("keys") or (),
            _completed_replay_keys(record, expected_cut_count),
        )
    return (
        str(record.get("entry_id") or "") not in approximate_detail_ids
        and _resolutions_are_group_size_only(resolutions)
    )


def count_approximate_records(
    records,
    *,
    policy: Mapping[str, Any] | None = None,
    entries: Sequence[Mapping[str, Any]] = (),
    summary: Mapping[str, Any] | None = None,
    entry_cut_counts: Mapping[str, Any] | None = None,
) -> int:
    """Count replayed corpus records whose resolutions include an approximate match.

    When ``policy.accept_group_size_change`` is set, a replay that the option
    accepts as exact (see :func:`corpus_policy_refusals`) is not counted.
    *entries* are the committed corpus entries; *summary* is the update
    summary, read when the committed entries are not available.
    """
    accept_group_size = bool((policy or {}).get("accept_group_size_change"))
    entries_by_id: Dict[str, Mapping[str, Any]] = {}
    approximate_detail_ids: set[str] = set()
    expected_counts: Dict[str, Any] = {}
    if accept_group_size:
        entries_by_id = {
            str(entry["id"]): entry
            for entry in (entries or ())
            if isinstance(entry, Mapping) and entry.get("id")
        }
        approximate_detail_ids = {
            str(item["entry_id"])
            for item in ((summary or {}).get("entries") or ())
            if isinstance(item, Mapping)
            and item.get("approximate") is True
            and item.get("entry_id")
        }
        expected_counts = dict(entry_cut_counts or {})
        expected_counts.update(_entry_cut_counts(entries))
    count = 0
    for record in records or ():
        if not isinstance(record, Mapping):
            continue
        if record.get("status") != "replayed" or record.get("replayed_here") is False:
            continue
        resolutions = record.get("resolutions") or ()
        if not any(
            isinstance(res, Mapping) and res.get("status") == "approximate"
            for res in resolutions
        ):
            continue
        entry_id_value = str(record.get("entry_id") or "")
        if accept_group_size and _is_accepted_group_size_change(
            record,
            entries_by_id.get(entry_id_value),
            expected_counts.get(entry_id_value),
            approximate_detail_ids,
        ):
            continue
        count += 1
    return count


def corpus_policy_failure(
    summary, policy, records=(), entries=(), entry_cut_counts=None,
    replayed_here=None,
):
    refusals = corpus_policy_refusals(
        summary,
        policy,
        records,
        entries,
        entry_cut_counts,
        replayed_here=replayed_here,
    )
    return ", ".join(item["reason"] for item in refusals) or None


def make_delta(
    base: Mapping[str, Any],
    rows: Sequence[Mapping[str, Any]],
    replay_records: Sequence[Mapping[str, Any]],
    expected_outcome: str = "success",
    provenance: Mapping[str, Any] | None = None,
) -> Dict[str, Any]:
    delta = {
        "delta_schema_version": DELTA_SCHEMA_VERSION,
        "base": normalize_corpus(dict(base)),
        "expected_outcome": expected_outcome,
        "replay_records": copy.deepcopy(list(replay_records)),
        "rows": copy.deepcopy([row for row in rows if row.get("recovery_state_search")]),
    }
    if provenance is not None:
        delta["provenance"] = copy.deepcopy(dict(provenance))
    _validate_delta_schema([delta])
    return delta


def _validate_delta_schema(deltas: Sequence[Mapping[str, Any]]) -> None:
    for index, delta in enumerate(deltas):
        if not isinstance(delta, Mapping):
            raise ChainCorpusError(
                "chain corpus delta {} must be a mapping".format(index)
            )
        version = delta.get("delta_schema_version")
        if version != DELTA_SCHEMA_VERSION:
            raise ChainCorpusError(
                "unsupported chain corpus delta schema version {} in delta {}; "
                "expected {} (re-run the shard to record final replay rows)".format(
                    version, index, DELTA_SCHEMA_VERSION
                )
            )
        rows = delta.get("rows")
        if not isinstance(rows, (list, tuple)):
            raise ChainCorpusError(
                "chain corpus delta {} rows must be a list".format(index)
            )
        if "provenance" in delta and not isinstance(delta.get("provenance"), Mapping):
            raise ChainCorpusError(
                "chain corpus delta {} provenance must be a mapping".format(index)
            )
        for row in rows:
            if not isinstance(row, Mapping):
                raise ChainCorpusError(
                    "chain corpus delta {} contains a non-mapping row".format(index)
                )
            replay = row.get("corpus_replay")
            if row.get("corpus_replay_step"):
                if not isinstance(replay, Mapping):
                    raise ChainCorpusError(
                        "chain corpus delta {} has a replay row without a "
                        "corpus_replay mapping; re-run the shard".format(index)
                    )
                if not isinstance(replay.get("final"), bool):
                    raise ChainCorpusError(
                        "chain corpus delta {} has a replay row without boolean "
                        "corpus_replay.final; re-run the shard".format(index)
                    )
            if (
                isinstance(replay, Mapping)
                and "resolutions" in replay
                and not isinstance(replay.get("resolutions"), (list, tuple))
            ):
                raise ChainCorpusError(
                    "chain corpus delta {} has non-list "
                    "corpus_replay.resolutions".format(index)
                )


_SHARD_DELTA_FILENAME_RE = re.compile(r"\.shard-(\d+)\.delta\.ya?ml$")


def _filename_shard_index(path: Path | str | None) -> int | None:
    if path is None:
        return None
    match = _SHARD_DELTA_FILENAME_RE.search(Path(path).name)
    return int(match.group(1)) if match else None


def _delta_is_discoveries_only(delta: Mapping[str, Any]) -> bool:
    """Return True when a shard delta contributes discoveries and no replay update.

    That is a delta whose audit failed strictly on findings, and a delta of a
    search stopped at its configured new-state bound unless the verdict
    causes it records are that bound alone.  Such a search has the replay
    evidence of a passing audit and is applied in full; one with findings
    beside the bound, or with no recorded causes, is not.
    """
    prov = delta.get("provenance")
    if not isinstance(prov, Mapping):
        return False
    audit = prov.get("audit")
    if not isinstance(audit, Mapping):
        return False
    status = audit.get("status")
    if status == BOUNDED_SEARCH_DELTA_AUDIT_STATUS:
        recorded = recorded_verdict_causes(
            audit.get("verdict_cause_ids"), stopped_at_new_state_bound=True
        )
        return classify_failed_verdict_causes(recorded) != "search_bound"
    return status == "failed_findings"


def _delta_provenance_refusals(
    deltas: Sequence[Mapping[str, Any]],
    *,
    required: bool = False,
    expected_shard_count: int | None = None,
    expected_replay_shard: int | str | None = None,
    delta_paths: Sequence[Path | str | None] | None = None,
    allow_bounded_search: bool = False,
) -> List[Dict[str, Any]]:
    """Return fail-closed audit and firmware provenance refusals.

    A ``failed_search_bound`` delta is refused ``audit_search_bound`` unless
    *allow_bounded_search* is set.
    """
    refusals: List[Dict[str, Any]] = []
    images: Dict[str, List[int]] = {}
    campaigns: Dict[str, List[int]] = {}
    shards: Dict[int, List[int]] = {}
    shard_counts: Dict[int, List[int]] = {}
    hex_digest = re.compile(r"^[0-9a-f]{64}$")
    for index, delta in enumerate(deltas):
        provenance = delta.get("provenance")
        if not isinstance(provenance, Mapping):
            if required:
                refusals.append({
                    "rule": "delta_provenance_missing",
                    "delta": index,
                    "reason": "shard delta has no audit or firmware provenance",
                })
            continue

        firmware_sha256 = provenance.get("firmware_sha256")
        if not isinstance(firmware_sha256, str) or not hex_digest.fullmatch(
            firmware_sha256
        ):
            refusals.append({
                "rule": "firmware_identity_missing",
                "delta": index,
                "reason": "shard delta has no valid firmware image identity",
            })
        else:
            images.setdefault(firmware_sha256, []).append(index)

        campaign_sha256 = provenance.get("campaign_sha256")
        if not isinstance(campaign_sha256, str) or not hex_digest.fullmatch(
            campaign_sha256
        ):
            refusals.append({
                "rule": "campaign_identity_missing",
                "delta": index,
                "reason": "shard delta has no valid audit campaign identity",
            })
        else:
            campaigns.setdefault(campaign_sha256, []).append(index)

        audit = provenance.get("audit")
        status = audit.get("status") if isinstance(audit, Mapping) else None
        if status == BOUNDED_SEARCH_DELTA_AUDIT_STATUS and not allow_bounded_search:
            refusals.append({
                "rule": "audit_search_bound",
                "delta": index,
                "audit_status": status,
                "reason": (
                    "shard state search stopped at its configured max_new_states "
                    "bound; pass --allow-bounded-search to publish it"
                ),
            })
        elif status not in SIGNED_DELTA_AUDIT_STATUSES:
            rule = "audit_failed" if status == "failed" else "audit_incomplete"
            refusals.append({
                "rule": rule,
                "delta": index,
                "audit_status": status,
                "reason": (
                    "shard audit failed"
                    if status == "failed"
                    else "shard audit did not complete and pass"
                ),
            })
        else:
            report_sha256 = audit.get("report_sha256")
            if not isinstance(report_sha256, str) or not hex_digest.fullmatch(
                report_sha256
            ):
                refusals.append({
                    "rule": "audit_report_identity_missing",
                    "delta": index,
                    "reason": "passing shard audit has no valid report identity",
                })
            delta_sha256 = audit.get("delta_sha256")
            if not isinstance(delta_sha256, str) or not hex_digest.fullmatch(
                delta_sha256
            ):
                refusals.append({
                    "rule": "audit_delta_identity_missing",
                    "delta": index,
                    "reason": "passing shard audit has no valid delta identity",
                })
            elif delta_sha256 != delta_payload_sha256(delta):
                refusals.append({
                    "rule": "delta_payload_mismatch",
                    "delta": index,
                    "reason": (
                        "shard delta contents do not match the completed audit"
                    ),
                })

        shard_index = provenance.get("shard_index")
        shard_count = provenance.get("shard_count")
        if (
            not isinstance(shard_index, int)
            or isinstance(shard_index, bool)
            or not isinstance(shard_count, int)
            or isinstance(shard_count, bool)
            or shard_count < 2
            or shard_index < 0
            or shard_index >= shard_count
        ):
            refusals.append({
                "rule": "shard_identity_invalid",
                "delta": index,
                "reason": "shard delta has an invalid shard index or count",
            })
        else:
            shards.setdefault(shard_index, []).append(index)
            shard_counts.setdefault(shard_count, []).append(index)
            if expected_shard_count is not None and shard_count != int(
                expected_shard_count
            ):
                refusals.append({
                    "rule": "shard_count_mismatch",
                    "delta": index,
                    "shard": shard_index,
                    "expected_shard_count": int(expected_shard_count),
                    "observed_shard_count": shard_count,
                    "reason": "shard delta count disagrees with the profile",
                })
            if delta_paths is not None and index < len(delta_paths):
                source_path = delta_paths[index]
                filename_shard = _filename_shard_index(source_path)
                if filename_shard is not None and filename_shard != shard_index:
                    refusals.append({
                        "rule": "filename_shard_mismatch",
                        "delta": index,
                        "filename": Path(source_path).name,
                        "filename_shard": filename_shard,
                        "provenance_shard": shard_index,
                        "shard": shard_index,
                        "reason": (
                            "delta filename shard-{} disagrees with "
                            "provenance.shard_index {}"
                        ).format(filename_shard, shard_index),
                    })

    if len(images) > 1:
        refusals.append({
            "rule": "incompatible_firmware",
            "firmware_sha256": sorted(images),
            "deltas": sorted(index for members in images.values() for index in members),
            "reason": "shard deltas were produced by different firmware images",
        })
    if len(campaigns) > 1:
        refusals.append({
            "rule": "incompatible_campaign",
            "campaign_sha256": sorted(campaigns),
            "deltas": sorted(
                index for members in campaigns.values() for index in members
            ),
            "reason": "shard deltas were produced by different audit campaigns",
        })
    if len(shard_counts) > 1:
        refusals.append({
            "rule": "incompatible_shard_count",
            "shard_counts": sorted(shard_counts),
            "reason": "shard deltas disagree on the campaign shard count",
        })
    for shard_index, indexes in sorted(shards.items()):
        if len(indexes) > 1:
            refusals.append({
                "rule": "duplicate_shard_identity",
                "shard": shard_index,
                "deltas": indexes,
                "reason": "more than one delta claims the same shard index",
            })
    shard_identity_usable = not any(
        item["rule"] in ("delta_provenance_missing", "shard_identity_invalid")
        for item in refusals
    )
    if expected_replay_shard is not None and shard_identity_usable:
        effective_shard_count = (
            int(expected_shard_count)
            if expected_shard_count is not None
            else (next(iter(shard_counts)) if len(shard_counts) == 1 else 0)
        )
        required_shards = (
            set(range(effective_shard_count))
            if expected_replay_shard == "all"
            else {int(expected_replay_shard)}
        )
        missing = sorted(required_shards - set(shards))
        for missing_shard in missing:
            refusals.append({
                "rule": "missing_replay_shard",
                "shard": missing_shard,
                "reason": "missing corpus delta for replay shard {}".format(
                    missing_shard
                ),
            })
    return refusals


def delta_provenance_refusals(
    deltas: Sequence[Mapping[str, Any]],
    *,
    required: bool = False,
    expected_shard_count: int | None = None,
    expected_replay_shard: int | str | None = None,
    delta_paths: Sequence[Path | str | None] | None = None,
    allow_bounded_search: bool = False,
) -> List[Dict[str, Any]]:
    """Validate publishable shard identity without mutating corpus state."""
    _validate_delta_schema(deltas)
    return _delta_provenance_refusals(
        deltas,
        required=required,
        expected_shard_count=expected_shard_count,
        expected_replay_shard=expected_replay_shard,
        delta_paths=delta_paths,
        allow_bounded_search=allow_bounded_search,
    )


def _selected_replay_records(
    deltas: Sequence[Mapping[str, Any]],
    *,
    include_discoveries_only: bool = False,
) -> List[Mapping[str, Any]]:
    """Choose one deterministic replay result for each corpus entry.

    By default the records come from the deltas whose replay updates are
    applied.  With *include_discoveries_only*, the records of discoveries-only
    deltas are selected as well: they are what those shards observed, and the
    checks on what was replayed read them although the corpus update does not.
    """
    grouped: Dict[str, List[Mapping[str, Any]]] = {}
    cut_counts: Dict[str, int] = {}
    for delta in deltas:
        if not include_discoveries_only and _delta_is_discoveries_only(delta):
            continue
        base = normalize_corpus(dict(delta.get("base") or {}))
        cut_counts.update(_entry_cut_counts(base.get("entries") or ()))
        for record in delta.get("replay_records") or ():
            if not isinstance(record, Mapping):
                continue
            grouped.setdefault(str(record.get("entry_id") or ""), []).append(record)

    incomplete = {
        "deferred", "budget_exhausted", "plan_requires_recovery_trace"
    }

    def priority(record: Mapping[str, Any]) -> int:
        count = cut_counts.get(str(record.get("entry_id") or ""))
        if _completed_replay_keys(record, count):
            return 2
        if str(record.get("status") or "") in incomplete:
            return 0
        return 1

    selected = []
    for entry_key in sorted(grouped):
        records = grouped[entry_key]
        completed = {
            canonical(
                _completed_replay_keys(record, cut_counts.get(entry_key))
            )
            for record in records
            if _completed_replay_keys(record, cut_counts.get(entry_key))
        }
        if len(completed) > 1:
            raise ChainCorpusError(
                "conflicting completed replay records for {}".format(entry_key)
            )
        selected.append(
            max(records, key=lambda record: (priority(record), canonical(record)))
        )
    return selected


def _merge_deltas_with_records(
    deltas: Sequence[Mapping[str, Any]],
    replay_records: Sequence[Mapping[str, Any]],
    *,
    retain_not_found_runs: int,
    max_entries: int,
) -> tuple[Dict[str, Any], Dict[str, Any]]:
    if not deltas:
        raise ChainCorpusError("no chain corpus deltas")
    first = deltas[0]
    if first.get("delta_schema_version") != DELTA_SCHEMA_VERSION:
        raise ChainCorpusError("unsupported chain corpus delta schema version")
    base = normalize_corpus(dict(first.get("base") or {}))
    expected = str(first.get("expected_outcome") or "success")
    rows_by_state: Dict[str, Mapping[str, Any]] = {}
    for index, delta in enumerate(deltas):
        if delta.get("delta_schema_version") != DELTA_SCHEMA_VERSION:
            raise ChainCorpusError("unsupported chain corpus delta schema version")
        if canonical(normalize_corpus(dict(delta.get("base") or {}))) != canonical(base):
            raise ChainCorpusError("chain corpus delta {} has a different base".format(index))
        if str(delta.get("expected_outcome") or "success") != expected:
            raise ChainCorpusError("chain corpus deltas disagree on expected outcome")
        discoveries_only = _delta_is_discoveries_only(delta)
        for row in delta.get("rows") or ():
            if discoveries_only and row.get("corpus_replay_step"):
                continue
            search = row.get("recovery_state_search") or {}
            identity = str(
                search.get("state_identity") or canonical(search.get("chain") or {})
            )
            replay = row.get("corpus_replay") or {}
            replay_resolutions = replay.get("resolutions")
            replay_depth = (
                len(replay_resolutions)
                if isinstance(replay_resolutions, (list, tuple))
                else search.get("generation", -1)
            )
            key = canonical({
                "identity": identity,
                "source": (
                    {
                        "corpus": str(replay.get("entry_id") or ""),
                        "final": replay.get("final", True) is not False,
                        "depth": replay_depth,
                    }
                    if row.get("corpus_replay_step")
                    else "exploration"
                ),
            })
            rows_by_state.setdefault(key, row)
    return update_corpus(
        base, list(rows_by_state.values()), list(replay_records),
        expected_outcome=expected, retain_not_found_runs=retain_not_found_runs,
        max_entries=max_entries,
    )


def merge_deltas(
    deltas: Sequence[Mapping[str, Any]],
    *,
    retain_not_found_runs: int = 3,
    max_entries: int = 1000,
    require_provenance: bool = False,
    expected_shard_count: int | None = None,
    expected_replay_shard: int | str | None = None,
    delta_paths: Sequence[Path | str | None] | None = None,
    allow_bounded_search: bool = False,
) -> tuple[Dict[str, Any], Dict[str, Any]]:
    _validate_delta_schema(deltas)
    refusals = _delta_provenance_refusals(
        deltas,
        required=require_provenance,
        expected_shard_count=expected_shard_count,
        expected_replay_shard=expected_replay_shard,
        delta_paths=delta_paths,
        allow_bounded_search=allow_bounded_search,
    )
    if refusals:
        base = (
            normalize_corpus(dict(deltas[0].get("base") or {}))
            if deltas
            else empty_corpus()
        )
        raise CorpusPublishRefused({
            "status": "refused",
            "added": [],
            "retired": [],
            "retired_ids": [],
            "kept": [entry["id"] for entry in base["entries"]],
            "refused": refusals,
        })
    return _merge_deltas_with_records(
        deltas,
        _selected_replay_records(deltas),
        retain_not_found_runs=retain_not_found_runs,
        max_entries=max_entries,
    )


def _corpus_history_guard(
    base: Mapping[str, Any], updated: Mapping[str, Any],
    replay_records: Sequence[Mapping[str, Any]],
    *, exact_replay_keys_only: bool = False,
) -> Dict[str, Any]:
    """Compare an update with committed corpus history."""
    normalized_base = normalize_corpus(dict(base))
    normalized_updated = normalize_corpus(dict(updated))
    before = {entry["id"]: entry for entry in normalized_base["entries"]}
    after = {entry["id"]: entry for entry in normalized_updated["entries"]}
    retired_after = {
        entry["id"]: entry for entry in normalized_updated["retired"]
    }
    recorded_before = {
        entry["id"]: entry
        for section in ("retired", "entries")
        for entry in normalized_base[section]
        if entry.get("keys")
    }
    recorded_after = {
        entry["id"]: entry
        for section in ("retired", "entries")
        for entry in normalized_updated[section]
        if entry.get("keys")
    }
    refusals: List[Dict[str, Any]] = []
    passed_history_ids = {
        entry["id"]
        for section in ("entries", "retired")
        for entry in normalized_base[section]
        if entry.get("ever_passed")
    }
    preserved_passed_ids = {
        entry["id"]
        for section in ("entries", "retired")
        for entry in normalized_updated[section]
        if entry.get("ever_passed")
    }

    rekeyed_entry_ids: Dict[str, str] = {}
    rekeyed_seeds: Dict[str, str] = {}
    exact_key_updates: Dict[str, List[Dict[str, Any]]] = {}
    for record in replay_records:
        old_id = str(record.get("entry_id") or "")
        old_entry = before.get(old_id)
        resolved_keys = _completed_replay_keys(
            record, _entry_cut_count(old_entry or {})
        )
        if not resolved_keys or old_entry is None:
            continue
        resolutions = record.get("resolutions") or ()
        all_exact = bool(resolutions) and all(
            isinstance(item, Mapping) and item.get("status") == "exact"
            for item in resolutions
        )
        group_size_only = (
            not all_exact
            and _is_group_size_only_resolution(
                resolutions, old_entry.get("keys") or (), resolved_keys
            )
        )
        if all_exact or group_size_only:
            exact_key_updates[old_id] = resolved_keys
        if exact_replay_keys_only and not (all_exact or group_size_only):
            continue
        resolved_id = entry_id(resolved_keys)
        if resolved_id != old_id:
            rekeyed_entry_ids[old_id] = resolved_id
            # Only an unresolved ordinal seed may move to the canonical
            # key-derived ID. A keyed entry is already established history,
            # even when it retains the seed purpose.
            if old_entry.get("point_ids"):
                for seed_id in _entry_seed_ids(old_entry):
                    rekeyed_seeds[seed_id] = resolved_id

    for chain_id in sorted(passed_history_ids - preserved_passed_ids):
        refusals.append({
            "rule": "ever_passed_history",
            "entry_id": chain_id,
            "reason": "merge would drop or re-key a chain that passed before",
        })

    for chain_id in sorted(set(recorded_before) & set(recorded_after)):
        before_keys = recorded_before[chain_id]["keys"]
        after_keys = recorded_after[chain_id]["keys"]
        observed_keys = exact_key_updates.get(chain_id) or ()
        identities_match = (
            len(before_keys) == len(after_keys)
            and all(
                cut_identity(before_key) == cut_identity(after_key)
                for before_key, after_key in zip(before_keys, after_keys)
            )
        )
        preserved_hints = identities_match and all(
            (
                before_key.get("index_hint") == after_key.get("index_hint")
                and (
                    "call_chain_occurrence_hint" not in before_key
                    or before_key["call_chain_occurrence_hint"]
                    == after_key.get("call_chain_occurrence_hint")
                )
                and (
                    "group_size_hint" not in before_key
                    or before_key["group_size_hint"]
                    == after_key.get("group_size_hint")
                    or (
                        index < len(observed_keys)
                        and after_key.get("group_size_hint")
                        == observed_keys[index].get("group_size_hint")
                    )
                )
            )
            for index, (before_key, after_key) in enumerate(
                zip(before_keys, after_keys)
            )
        )
        if not preserved_hints:
            refusals.append({
                "rule": "recorded_key_history",
                "entry_id": chain_id,
                "reason": "merge would replace a chain's recorded keys",
            })

    for chain_id, entry in before.items():
        protected_purposes = sorted(
            _SIZE_PROTECTED_PURPOSES.intersection(entry.get("purposes") or ())
        )
        if not protected_purposes or chain_id in after:
            continue
        retired_entry = retired_after.get(chain_id)
        successor_id = (
            str(retired_entry.get("superseded_by") or "")
            if isinstance(retired_entry, Mapping)
            else ""
        )
        successor = after.get(successor_id)
        missing_purposes = sorted(
            set(protected_purposes)
            - set((successor or {}).get("purposes") or ())
        )
        missing_seed_ids = sorted(
            _entry_seed_ids(entry) - _entry_seed_ids(successor or {})
        )
        preserved_source = False
        preserved_displacement_source = False
        if retired_entry is not None:
            comparable = copy.deepcopy(retired_entry)
            for field in _RETIREMENT_FIELDS:
                comparable.pop(field, None)
            preserved_source = canonical(comparable) == canonical(entry)
            replay_comparable = copy.deepcopy(comparable)
            committed_comparable = copy.deepcopy(entry)
            for field in _REPLAY_HISTORY_FIELDS:
                replay_comparable.pop(field, None)
                committed_comparable.pop(field, None)
            preserved_displacement_source = (
                canonical(replay_comparable) == canonical(committed_comparable)
            )
        displaced_by = (
            str(retired_entry.get("displaced_by") or "")
            if isinstance(retired_entry, Mapping)
            else ""
        )
        displaced_for_failure = after.get(displaced_by)
        valid_failure_displacement = bool(
            retired_entry is not None
            and retired_entry.get("retired_reason") == "displaced_by_failure"
            and protected_purposes == ["boundary"]
            and displaced_for_failure is not None
            and displaced_for_failure.get("last_outcome") == "fail"
            and displaced_for_failure.get("signature")
            and preserved_displacement_source
        )
        if valid_failure_displacement:
            continue
        valid_supersession = bool(
            retired_entry is not None
            and retired_entry.get("retired_reason") == "superseded"
            and retired_entry.get("supersession_reason")
            and successor_id
            and successor is not None
            and not missing_purposes
            and not missing_seed_ids
            and preserved_source
        )
        if valid_supersession:
            continue
        resolved_id = rekeyed_entry_ids.get(chain_id)
        resolved = after.get(resolved_id or "")
        ordinal_seed_resolution = bool(
            entry.get("point_ids")
            and resolved is not None
            and chain_id in (resolved.get("seed_ids") or ())
            and set(protected_purposes).issubset(
                resolved.get("purposes") or ()
            )
        )
        if ordinal_seed_resolution:
            continue
        refusal = {
            "rule": "protected_purpose_history",
            "entry_id": chain_id,
            "purposes": protected_purposes,
            "reason": "merge would retire or remove a protected corpus chain",
        }
        if successor_id:
            refusal["successor_id"] = successor_id
            refusal["missing_purposes"] = missing_purposes
            refusal["missing_seed_ids"] = missing_seed_ids
            if not preserved_source:
                refusal["source_history_changed"] = True
            refusal["reason"] = (
                "invalid protected-chain supersession"
                + (
                    ": missing purposes {}".format(", ".join(missing_purposes))
                    if missing_purposes else ""
                )
                + (
                    ": missing seed aliases {}".format(", ".join(missing_seed_ids))
                    if missing_seed_ids else ""
                )
                + (": retired source history changed" if not preserved_source else "")
            )
        refusals.append(refusal)

    required_seed_ids: Dict[str, str] = {}
    for record in replay_records:
        old_id = str(record.get("entry_id") or "")
        old_entry = before.get(old_id)
        resolved_keys = _completed_replay_keys(
            record, _entry_cut_count(old_entry or {})
        )
        if not resolved_keys or old_entry is None:
            continue
        if not old_entry.get("point_ids"):
            continue
        if exact_replay_keys_only:
            resolutions = record.get("resolutions") or ()
            if not resolutions or any(
                not isinstance(item, Mapping) or item.get("status") != "exact"
                for item in resolutions
            ):
                continue
        for seed_id in _entry_seed_ids(old_entry):
            required_seed_ids[seed_id] = entry_id(resolved_keys)
    for seed_id, resolved_id in sorted(required_seed_ids.items()):
        resolved = after.get(resolved_id)
        if resolved is None or seed_id not in _entry_seed_ids(resolved):
            refusals.append({
                "rule": "resolved_seed_identity",
                "seed_id": seed_id,
                "entry_id": resolved_id,
                "reason": "resolved seed is absent under the chain ID produced by its keys",
            })

    return {
        "refused": refusals,
        "before": before,
        "after": after,
        "rekeyed_entry_ids": rekeyed_entry_ids,
        "rekeyed_seeds": rekeyed_seeds,
    }


# Refusal rules whose ``reason`` is already the complete refusal message.
_SELF_DESCRIBING_REFUSAL_RULES = frozenset(
    {"corpus_refused", "protected_entries_exceed_max_entries"}
)


def corpus_refusal_message(refused: Sequence[Any]) -> str:
    """Return the message for a corpus update refusal list.

    *refused* is the structured ``{rule, reason, ...}`` list an audit stores
    as ``summary.chain_corpus.refused``.  The audit verdict and
    ``tardigrade report --rejudge`` both render it through this function.
    """
    reasons = [
        str(item.get("reason") or item) if isinstance(item, Mapping) else str(item)
        for item in refused
    ]
    if refused and all(
        isinstance(item, Mapping)
        and item.get("rule") in _SELF_DESCRIBING_REFUSAL_RULES
        for item in refused
    ):
        return "; ".join(reasons)
    return "corpus update refused: " + "; ".join(reasons)


def corpus_history_refusals(
    base: Mapping[str, Any], updated: Mapping[str, Any],
    replay_records: Sequence[Mapping[str, Any]],
    *, exact_replay_keys_only: bool = False,
) -> List[Dict[str, Any]]:
    """Return publication-equivalent history refusals for a corpus update."""
    return _corpus_history_guard(
        base, updated, replay_records,
        exact_replay_keys_only=exact_replay_keys_only,
    )["refused"]


def publish_deltas(
    working: Mapping[str, Any],
    deltas: Sequence[Mapping[str, Any]],
    *,
    seeds: Sequence[Any] = (),
    retain_not_found_runs: int = 3,
    max_entries: int = 1000,
    policy: Mapping[str, Any] | None = None,
    require_provenance: bool = False,
    expected_shard_count: int | None = None,
    expected_replay_shard: int | str | None = None,
    delta_paths: Sequence[Path | str | None] | None = None,
    working_path: Path | str | None = None,
    allow_incomplete_replay: bool = False,
    allow_bounded_search: bool = False,
) -> tuple[Dict[str, Any], Dict[str, Any]]:
    """Merge shard deltas after enforcing working-corpus history invariants."""
    _validate_delta_schema(deltas)
    base = _import_seeds(working, seeds)
    refusals = _delta_provenance_refusals(
        deltas,
        required=require_provenance,
        expected_shard_count=expected_shard_count,
        expected_replay_shard=expected_replay_shard,
        delta_paths=delta_paths,
        allow_bounded_search=allow_bounded_search,
    )
    for index, delta in enumerate(deltas):
        delta_base = normalize_corpus(dict(delta.get("base") or {}))
        if canonical(delta_base) != canonical(base):
            item: Dict[str, Any] = {
                "rule": "working_base",
                "delta": index,
                "reason": "delta base does not match the complete working corpus",
            }
            if working_path is not None:
                item["working_path"] = str(working_path)
            if delta_paths is not None and index < len(delta_paths) and delta_paths[index] is not None:
                item["delta_path"] = str(delta_paths[index])
            refusals.append(item)
    if refusals:
        raise CorpusPublishRefused({
            "status": "refused",
            "added": [],
            "retired": [],
            "retired_ids": [],
            "kept": [entry["id"] for entry in base["entries"]],
            "refused": refusals,
        })

    # Replay updates are applied from the deltas that are not
    # discoveries-only.  What every shard replayed, including a
    # discoveries-only one, is still evidence: it takes part in the conflict
    # check, the replay listing and the replay policy.
    selected_replay_records = _selected_replay_records(deltas)
    recorded_replay_records = _selected_replay_records(
        deltas, include_discoveries_only=True
    )
    base_cut_counts = _entry_cut_counts(base.get("entries") or ())
    incomplete_replay_entry_ids = sorted({
        entry_id_value
        for delta in deltas
        if not _delta_is_discoveries_only(delta)
        for record in (delta.get("replay_records") or ())
        if isinstance(record, Mapping)
        if record.get("status") == "replayed"
        for entry_id_value in [str(record.get("entry_id") or "")]
        if entry_id_value in base_cut_counts
        and _completed_replay_keys(
            record, base_cut_counts[entry_id_value]
        ) is None
    })
    if incomplete_replay_entry_ids:
        raise CorpusPublishRefused({
            "status": "refused",
            "added": [],
            "retired": [],
            "kept": [entry["id"] for entry in base["entries"]],
            "refused": [{
                "rule": "incomplete_replay_evidence",
                "entry_ids": incomplete_replay_entry_ids,
                "reason": (
                    "completed replay records require one resolution and "
                    "resolved key for every corpus cut"
                ),
            }],
        })
    final_replay_rows: Dict[str, List[Dict[str, str]]] = {}
    applied_final_replay_keys: Dict[str, set[str]] = {}
    for delta in deltas:
        applied = not _delta_is_discoveries_only(delta)
        expected = str(delta.get("expected_outcome") or "success")
        for row in delta.get("rows") or ():
            if not isinstance(row, Mapping) or row.get("corpus_replay_step") is not True:
                continue
            replay = row.get("corpus_replay")
            if not isinstance(replay, Mapping) or replay.get("final") is not True:
                continue
            entry_id_value = str(replay.get("entry_id") or "")
            keys = canonical(_keys_from_row(row))
            final_replay_rows.setdefault(entry_id_value, []).append({
                "keys": keys,
                "result": canonical({
                    "outcome": result_outcome(row, expected),
                    "signature": result_signature(row, expected),
                }),
            })
            if applied:
                applied_final_replay_keys.setdefault(entry_id_value, set()).add(keys)
    conflicting_final_entry_ids = sorted(
        entry_id_value
        for entry_id_value, evidence in final_replay_rows.items()
        if len({(item["keys"], item["result"]) for item in evidence}) > 1
    )
    if conflicting_final_entry_ids:
        raise CorpusPublishRefused({
            "status": "refused",
            "added": [],
            "retired": [],
            "kept": [entry["id"] for entry in base["entries"]],
            "refused": [{
                "rule": "conflicting_final_replay_rows",
                "entry_ids": conflicting_final_entry_ids,
                "reason": "completed replay rows disagree for the same corpus entry",
            }],
        })
    orphan_replay_entry_ids = sorted(
        entry_id_value
        for record in selected_replay_records
        if record.get("status") == "replayed"
        for entry_id_value in [str(record.get("entry_id") or "")]
        for expected_keys in [
            _completed_replay_keys(
                record, base_cut_counts.get(entry_id_value),
            )
        ]
        if expected_keys is not None
        and canonical(expected_keys)
        not in applied_final_replay_keys.get(entry_id_value, ())
    )
    if orphan_replay_entry_ids:
        raise CorpusPublishRefused({
            "status": "refused",
            "added": [],
            "retired": [],
            "kept": [entry["id"] for entry in base["entries"]],
            "refused": [{
                "rule": "missing_final_replay_row",
                "entry_ids": orphan_replay_entry_ids,
                "reason": (
                    "completed replay records require matching final replay rows"
                ),
            }],
        })
    listed_entry_ids = {
        str(record.get("entry_id") or "")
        for record in recorded_replay_records
    }
    invalid_deferred_records = [
        {
            "entry_id": str(record.get("entry_id") or ""),
        }
        for record in recorded_replay_records
        if record.get("status") == "deferred"
        and record.get("reason") not in {
            "replay_entry_limit", "replay_wall_time_limit"
        }
    ]
    if invalid_deferred_records:
        raise CorpusPublishRefused({
            "status": "refused",
            "added": [],
            "retired": [],
            "kept": [entry["id"] for entry in base["entries"]],
            "refused": [{
                "rule": "deferred_replay_manifest",
                "records": invalid_deferred_records,
                "reason": "deferred replay records require a recognized budget reason",
            }],
        })
    unlisted_entry_ids = sorted(
        entry["id"]
        for entry in base["entries"]
        if entry["id"] not in listed_entry_ids
    )
    if unlisted_entry_ids:
        raise CorpusPublishRefused({
            "status": "refused",
            "added": [],
            "retired": [],
            "kept": [entry["id"] for entry in base["entries"]],
            "refused": [{
                "rule": "complete_replay_listing",
                "entry_ids": unlisted_entry_ids,
                "reason": "store reset omitted working-corpus replay records",
            }],
        })

    if not allow_incomplete_replay:
        plan_trace_ids = sorted({
            str(record.get("entry_id") or "")
            for record in recorded_replay_records
            if record.get("status") == "plan_requires_recovery_trace"
            and record.get("entry_id")
        })
        if plan_trace_ids:
            raise CorpusPublishRefused({
                "status": "refused",
                "added": [],
                "discoveries": [],
                "rekeyed": [],
                "retired": [],
                "kept": [entry["id"] for entry in base["entries"]],
                "refused": [{
                    "rule": "plan_requires_recovery_trace",
                    "entry_ids": plan_trace_ids,
                    "reason": (
                        "plan_requires_recovery_trace records cannot be published: "
                        + ", ".join(plan_trace_ids)
                    ),
                }],
            })
        unknown_status_ids = sorted({
            str(record.get("entry_id") or "")
            for record in recorded_replay_records
            if record.get("status") not in {
                "replayed", "not_found", "deferred", "budget_exhausted",
                "plan_requires_recovery_trace",
            }
            and record.get("entry_id")
        })
        if unknown_status_ids:
            raise CorpusPublishRefused({
                "status": "refused",
                "added": [],
                "discoveries": [],
                "rekeyed": [],
                "retired": [],
                "kept": [entry["id"] for entry in base["entries"]],
                "refused": [{
                    "rule": "incomplete_replay_status",
                    "entry_ids": unknown_status_ids,
                    "reason": (
                        "incomplete replay status cannot be published: "
                        + ", ".join(unknown_status_ids)
                    ),
                }],
            })

    effective_policy = dict(policy or {})
    if allow_incomplete_replay:
        effective_policy["allow_incomplete_replay"] = True
    merged, merge_summary = _merge_deltas_with_records(
        deltas,
        selected_replay_records,
        retain_not_found_runs=retain_not_found_runs,
        max_entries=max_entries,
    )
    guard = _corpus_history_guard(base, merged, selected_replay_records)
    refusals.extend(guard["refused"])
    refusals.extend(corpus_policy_refusals(
        merge_summary,
        effective_policy,
        recorded_replay_records,
        entries=base.get("entries") or (),
    ))
    before = guard["before"]
    after = guard["after"]
    rekeyed_entry_ids = guard["rekeyed_entry_ids"]
    rekeyed_seeds = guard["rekeyed_seeds"]

    rekeyed_source_ids = {
        source_id
        for source_id, target_id in rekeyed_entry_ids.items()
        if target_id in after and before[source_id].get("point_ids")
    }
    rekeyed_target_ids = {
        target_id for target_id in rekeyed_seeds.values() if target_id in after
    }
    all_rekeyed_pairs = [
        {"from_entry_id": source_id, "entry_id": target_id}
        for source_id, target_id in sorted(rekeyed_entry_ids.items())
        if target_id in after and source_id != target_id
    ]
    all_rekeyed_target_ids = {
        item["entry_id"] for item in all_rekeyed_pairs
    } | rekeyed_target_ids
    supersessions = [
        {
            "entry_id": entry["id"],
            "successor_id": entry["superseded_by"],
            "reason": entry.get("supersession_reason"),
            "forced": bool(entry.get("supersession_forced")),
        }
        for entry in normalize_corpus(dict(merged))["retired"]
        if entry.get("retired_reason") == "superseded"
        and entry["id"] in before
        and entry["id"] not in after
    ]
    superseded_ids = {item["entry_id"] for item in supersessions}
    superseded_target_ids = {
        item["successor_id"]
        for item in supersessions
        if item.get("successor_id") in after
    }
    discoveries = sorted(
        set(after) - set(before) - all_rekeyed_target_ids - superseded_target_ids
    )
    retired_ids = sorted(
        set(before) - set(after) - rekeyed_source_ids - superseded_ids
    )
    retired_details_by_id = {
        str(item["entry_id"]): dict(item)
        for item in (merge_summary.get("retired") or ())
        if isinstance(item, Mapping) and item.get("entry_id")
    }
    retired_corpus_by_id = {
        entry["id"]: entry for entry in normalize_corpus(dict(merged))["retired"]
    }
    retired_objects = [
        retired_details_by_id.get(entry_id)
        or {
            "entry_id": entry_id,
            "reason": str(
                retired_corpus_by_id.get(entry_id, {}).get("retired_reason")
                or "removed_by_merge"
            ),
            "purposes": list(
                retired_corpus_by_id.get(entry_id, {}).get("purposes") or []
            ),
        }
        for entry_id in retired_ids
    ]
    report = {
        "status": "refused" if refusals else "published",
        "added": sorted(set(after) - set(before) - rekeyed_target_ids),
        "discoveries": discoveries,
        "rekeyed": all_rekeyed_pairs,
        "group_size_refreshed": list(merge_summary.get("group_size_refreshed") or []),
        "retired": retired_objects,
        "retired_ids": retired_ids,
        "superseded": supersessions,
        "kept": sorted(set(before) & set(after)),
        "rekeyed_seeds": [
            {"seed_id": seed_id, "entry_id": target_id}
            for seed_id, target_id in sorted(rekeyed_seeds.items())
            if target_id in after
        ],
        "refused": refusals,
        "merge_summary": merge_summary,
    }
    if refusals:
        raise CorpusPublishRefused(report)
    return merged, report


def build_merge_publication_summary(
    base: Mapping[str, Any],
    merged: Mapping[str, Any],
    merge_summary: Mapping[str, Any],
) -> Dict[str, Any]:
    """Wrap a standalone ``merge_deltas`` result in the canonical publication summary shape."""
    norm_base = normalize_corpus(dict(base))
    norm_merged = normalize_corpus(dict(merged))
    before = {entry["id"]: entry for entry in norm_base["entries"]}
    after = {entry["id"] for entry in norm_merged["entries"]}
    rekeyed = [
        dict(item)
        for item in (merge_summary.get("rekeyed") or ())
        if isinstance(item, Mapping)
    ]
    # update_corpus lists each re-key as {"from_entry_id", "entry_id"}. As in
    # publish_deltas, only an ordinal seed resolved to its keyed chain is
    # neither a retirement nor an addition.
    rekeyed_pairs = {
        str(item["from_entry_id"]): str(item["entry_id"])
        for item in rekeyed
        if item.get("from_entry_id") and item.get("entry_id")
    }
    rekeyed_seeds = {
        source_id: target_id
        for source_id, target_id in rekeyed_pairs.items()
        if target_id in after and before.get(source_id, {}).get("point_ids")
    }
    rekeyed_source_ids = set(rekeyed_seeds)
    rekeyed_target_ids = set(rekeyed_seeds.values())
    all_rekeyed_target_ids = {
        target_id for target_id in rekeyed_pairs.values() if target_id in after
    }
    retired_from_summary = [
        dict(item)
        for item in (merge_summary.get("retired") or ())
        if isinstance(item, Mapping) and item.get("entry_id")
    ]
    retired_by_id = {str(item["entry_id"]): item for item in retired_from_summary}
    retired_corpus_by_id = {entry["id"]: entry for entry in norm_merged["retired"]}
    retired_ids = sorted(
        (set(before) - set(after) - rekeyed_source_ids) | set(retired_by_id)
    )
    retired_objects = [
        retired_by_id.get(entry_id)
        or {
            "entry_id": entry_id,
            "reason": str(
                retired_corpus_by_id.get(entry_id, {}).get("retired_reason")
                or "removed_by_merge"
            ),
            "purposes": list(
                retired_corpus_by_id.get(entry_id, {}).get("purposes") or []
            ),
        }
        for entry_id in retired_ids
    ]
    return {
        "status": "published",
        "added": sorted(after - set(before) - rekeyed_target_ids),
        "discoveries": sorted(after - set(before) - all_rekeyed_target_ids),
        "rekeyed": rekeyed,
        "group_size_refreshed": [
            dict(item)
            for item in (merge_summary.get("group_size_refreshed") or ())
            if isinstance(item, Mapping)
        ],
        "retired": retired_objects,
        "retired_ids": retired_ids,
        "superseded": [],
        "kept": sorted(set(before) & after),
        "rekeyed_seeds": [
            {"seed_id": seed_id, "entry_id": target_id}
            for seed_id, target_id in sorted(rekeyed_seeds.items())
        ],
        "refused": [],
        "merge_summary": copy.deepcopy(dict(merge_summary)),
    }


def validate_exploration_deltas(
    working: Mapping[str, Any],
    deltas: Sequence[Mapping[str, Any]],
    *,
    seeds: Sequence[Any] = (),
    expected_shard_count: int | None = None,
    delta_paths: Sequence[Path | str | None] | None = None,
    working_path: Path | str | None = None,
    allow_bounded_search: bool = False,
) -> Dict[str, Any]:
    """Validate exploration-only shard deltas against working corpus and provenance."""
    _validate_delta_schema(deltas)
    base = _import_seeds(working, seeds)
    refusals = _delta_provenance_refusals(
        deltas,
        required=True,
        expected_shard_count=expected_shard_count,
        expected_replay_shard=None,
        delta_paths=delta_paths,
        allow_bounded_search=allow_bounded_search,
    )
    for index, delta in enumerate(deltas):
        delta_base = normalize_corpus(dict(delta.get("base") or {}))
        if canonical(delta_base) != canonical(base):
            item: Dict[str, Any] = {
                "rule": "working_base",
                "delta": index,
                "reason": "delta base does not match the complete working corpus",
            }
            if working_path is not None:
                item["working_path"] = str(working_path)
            if delta_paths is not None and index < len(delta_paths) and delta_paths[index] is not None:
                item["delta_path"] = str(delta_paths[index])
            refusals.append(item)
    before_ids = {entry["id"] for entry in base["entries"]}
    discovered_ids = set()
    for delta in deltas:
        expected_outcome = str(delta.get("expected_outcome") or "success")
        for cand in discovery_candidates(delta.get("rows") or (), expected_outcome):
            cid = str(cand.get("id") or "")
            if cid and cid not in before_ids:
                discovered_ids.add(cid)
    report = {
        "status": "refused" if refusals else "validated_exploration_shard",
        "added": sorted(discovered_ids),
        "discoveries": sorted(discovered_ids),
        "rekeyed": [],
        "retired": [],
        "retired_ids": [],
        "kept": sorted(before_ids),
        "refused": refusals,
    }
    if refusals:
        raise CorpusPublishRefused(report)
    return report


def load_delta(path: Path | str) -> Dict[str, Any]:
    try:
        value = _yaml_safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ChainCorpusError("cannot read chain corpus delta {}: {}".format(path, exc)) from exc
    if not isinstance(value, dict):
        raise ChainCorpusError("chain corpus delta must be a mapping")
    _validate_delta_schema([value])
    return value


def load_key_chain_spec(value: str | Path) -> List[Dict[str, Any]]:
    """Load successor keys from an inline YAML/JSON list or a YAML/JSON file."""
    text = str(value)
    candidate = Path(text).expanduser()
    try:
        is_file = candidate.is_file()
    except OSError as exc:
        if exc.errno != errno.ENAMETOOLONG:
            raise ChainCorpusError(
                "cannot inspect successor keys path: {}".format(exc)
            ) from exc
        is_file = False
    try:
        raw = _yaml_safe_load(candidate.read_text(encoding="utf-8") if is_file else text)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ChainCorpusError("cannot read successor keys: {}".format(exc)) from exc
    if isinstance(raw, Mapping) and "keys" in raw:
        raw = raw["keys"]
    if not isinstance(raw, list) or not raw:
        raise ChainCorpusError("successor keys must be a non-empty list")
    return [
        _validate_key(key, "successor_keys[{}]".format(index))
        for index, key in enumerate(raw)
    ]


def load_keys_file(path: Path | str) -> List[Dict[str, Any]]:
    """Load and validate an ordered key list from a YAML/JSON file.

    Hint fields (``index_hint``, ``group_size_hint``, ``call_chain_occurrence_hint``)
    are optional because they do not affect canonical chain IDs, and are validated
    when present.
    """
    source = Path(path).expanduser()
    try:
        text = source.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ChainCorpusError(
            "cannot read keys file {}: {}".format(source, exc)
        ) from exc
    try:
        raw = _yaml_safe_load(text)
    except yaml.YAMLError as exc:
        raise ChainCorpusError(
            "cannot parse keys file {}: {}".format(source, exc)
        ) from exc
    if isinstance(raw, Mapping) and "keys" in raw:
        raw = raw["keys"]
    if not isinstance(raw, list) or not raw:
        raise ChainCorpusError(
            "keys file {} must contain a non-empty list of keys or a mapping with a 'keys' list".format(
                source
            )
        )
    return [
        _validate_key(
            key,
            "keys[{}]".format(index),
            require_index_hint=False,
        )
        for index, key in enumerate(raw)
    ]


def load_keys_spec(value: str | Path) -> List[Dict[str, Any]]:
    """Load an ordered key list from inline YAML/JSON or a YAML/JSON file.

    Hint fields are optional (matching ``load_keys_file``) and validated when
    present. Invalid inline values and missing paths raise ``ChainCorpusError``
    naming the argument.
    """
    text = str(value)
    candidate = Path(text).expanduser()
    is_file = False
    is_dir = False
    try:
        is_file = candidate.is_file()
        is_dir = candidate.is_dir()
    except OSError as exc:
        if exc.errno != errno.ENAMETOOLONG:
            raise ChainCorpusError(
                "cannot inspect --keys {!r}: {}".format(text, exc)
            ) from exc
    if is_file:
        return load_keys_file(candidate)
    if is_dir:
        raise ChainCorpusError(
            "cannot read --keys {!r}: path is a directory".format(text)
        )
    try:
        raw = _yaml_safe_load(text)
    except yaml.YAMLError as exc:
        raise ChainCorpusError(
            "cannot parse --keys {!r} as inline YAML/JSON and no such file exists: {}".format(
                text, exc
            )
        ) from exc
    if isinstance(raw, Mapping) and "keys" in raw:
        raw = raw["keys"]
    if not isinstance(raw, list) or not raw:
        raise ChainCorpusError(
            "--keys {!r} is neither an existing file nor a non-empty YAML/JSON "
            "list of keys (or mapping with a 'keys' list)".format(text)
        )
    return [
        _validate_key(
            key,
            "keys[{}]".format(index),
            require_index_hint=False,
        )
        for index, key in enumerate(raw)
    ]


def seed_only_corpus(seeds: Sequence[Any]) -> Dict[str, Any]:
    """Build an active corpus view from configured seed chains alone.

    Matches the corpus an audit loads when ``corpus.path`` does not yet exist
    and ``seed_chains`` are configured.
    """
    return _import_seeds(empty_corpus(), seeds)


def annotate_publish_output_summary(
    summary: Dict[str, Any],
    *,
    deltas: Sequence[Mapping[str, Any]],
    delta_paths: Sequence[Path | str | None],
    output_before: Sequence[str],
    include_siblings: bool = False,
) -> Dict[str, Any]:
    """Attach output-relative discovery fields (and per-sibling breakdown) to a summary."""
    output_before_sorted = sorted({str(eid) for eid in output_before if eid})
    output_before_set = set(output_before_sorted)
    discoveries = [str(eid) for eid in (summary.get("discoveries") or ())]
    discoveries_set = set(discoveries)
    summary["output_before"] = output_before_sorted
    summary["new_in_output"] = sorted(discoveries_set - output_before_set)
    if include_siblings:
        sibling_entries: List[Dict[str, Any]] = []
        for idx, delta in enumerate(deltas):
            path_val = (
                str(delta_paths[idx])
                if idx < len(delta_paths) and delta_paths[idx] is not None
                else ""
            )
            prov = delta.get("provenance") if isinstance(delta.get("provenance"), Mapping) else {}
            shard_index = prov.get("shard_index")
            expected_outcome = str(delta.get("expected_outcome") or "success")
            delta_cand_ids = {
                str(cand.get("id") or "")
                for cand in discovery_candidates(delta.get("rows") or (), expected_outcome)
                if cand.get("id")
            }
            delta_discoveries = sorted(delta_cand_ids & discoveries_set)
            delta_discoveries_set = set(delta_discoveries)
            sibling_entries.append({
                "path": path_val,
                "shard_index": shard_index,
                "discoveries": delta_discoveries,
                "new_in_output": sorted(delta_discoveries_set - output_before_set),
                "already_in_output": sorted(delta_discoveries_set & output_before_set),
            })
        summary["siblings"] = sibling_entries
    return summary


def corpus_inventory(
    corpus: Mapping[str, Any],
    *,
    prefix: int | None = None,
) -> Dict[str, Any]:
    """Return active-entry IDs, key counts, optional prefix IDs, and entries_available."""
    if prefix is not None and (type(prefix) is not int or prefix < 1):
        raise ChainCorpusError("prefix must be a positive integer")
    normalized = normalize_corpus(dict(corpus))
    entries: List[Dict[str, Any]] = []
    for entry in normalized["entries"]:
        keys = entry.get("keys") or []
        item: Dict[str, Any] = {
            "id": entry["id"],
            "key_count": len(keys),
        }
        if prefix is not None:
            item["prefix_id"] = entry_id(keys[:prefix]) if len(keys) >= prefix else None
        entries.append(item)
    result: Dict[str, Any] = {
        "entries_available": len(entries),
        "entries": entries,
    }
    if prefix is not None:
        result["prefix"] = prefix
    return result


_SHARD_DELTA_FULL_RE = re.compile(
    r"^(?P<prefix>.+)\.shard-(?P<shard>\d+)\.delta\.ya?ml$"
)
_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def gather_compatible_sibling_deltas(
    delta_path: Path | str,
    delta: Mapping[str, Any],
    *,
    allow_bounded_search: bool = False,
) -> Tuple[List[Path], List[Dict[str, Any]], List[Dict[str, str]]]:
    """Discover compatible passed sibling shard deltas beside ``delta_path``.

    Returns ``(delta_paths, deltas, skipped_siblings)`` where ``delta_paths``
    and ``deltas`` contain the given delta plus every compatible sibling in
    deterministic shard-index order, and ``skipped_siblings`` lists excluded
    sibling files with ``{"path": str, "reason": str}``.  A
    ``failed_search_bound`` sibling is gathered only with
    *allow_bounded_search*.
    """
    source_path = Path(delta_path)
    match = _SHARD_DELTA_FULL_RE.match(source_path.name)
    if not match:
        return [source_path], [dict(delta)], []
    ref_prefix = match.group("prefix")
    ref_resolved = source_path.expanduser().resolve()
    ref_prov = delta.get("provenance")
    if not isinstance(ref_prov, Mapping):
        return [source_path], [dict(delta)], []
    ref_firmware = ref_prov.get("firmware_sha256")
    ref_campaign = ref_prov.get("campaign_sha256")
    ref_shard_count = ref_prov.get("shard_count")
    ref_shard_index = ref_prov.get("shard_index")
    if (
        not isinstance(ref_firmware, str)
        or not isinstance(ref_campaign, str)
        or isinstance(ref_shard_count, bool)
        or not isinstance(ref_shard_count, int)
        or isinstance(ref_shard_index, bool)
        or not isinstance(ref_shard_index, int)
    ):
        return [source_path], [dict(delta)], []
    try:
        ref_base_canonical = canonical(normalize_corpus(dict(delta.get("base") or {})))
    except (ChainCorpusError, TypeError, ValueError):
        return [source_path], [dict(delta)], []

    parent = source_path.parent
    candidates: List[Tuple[int, str, Path]] = []
    try:
        entries = list(parent.iterdir())
    except OSError:
        entries = []
    for entry in entries:
        if not entry.is_file():
            continue
        sib_match = _SHARD_DELTA_FULL_RE.match(entry.name)
        if not sib_match or sib_match.group("prefix") != ref_prefix:
            continue
        try:
            if entry.expanduser().resolve() == ref_resolved:
                continue
        except OSError:
            continue
        candidates.append((int(sib_match.group("shard")), entry.name, entry))
    candidates.sort(key=lambda item: (item[0], item[1]))

    accepted: List[Tuple[int, str, Path, Dict[str, Any]]] = [
        (ref_shard_index, source_path.name, source_path, dict(delta))
    ]
    seen_shards = {ref_shard_index}
    skipped: List[Dict[str, str]] = []

    for filename_shard, name, candidate in candidates:
        try:
            sib_delta = load_delta(candidate)
        except (ChainCorpusError, OSError):
            skipped.append({"path": str(candidate), "reason": "invalid_delta"})
            continue

        sib_prov = sib_delta.get("provenance")
        if not isinstance(sib_prov, Mapping):
            skipped.append({"path": str(candidate), "reason": "audit_not_passed"})
            continue

        audit = sib_prov.get("audit")
        audit_status = audit.get("status") if isinstance(audit, Mapping) else None
        if audit_status not in SIGNED_DELTA_AUDIT_STATUSES or (
            audit_status == BOUNDED_SEARCH_DELTA_AUDIT_STATUS
            and not allow_bounded_search
        ):
            skipped.append({"path": str(candidate), "reason": "audit_not_passed"})
            continue
        report_sha256 = audit.get("report_sha256")
        delta_sha256 = audit.get("delta_sha256")
        if (
            not isinstance(report_sha256, str)
            or not _HEX_SHA256_RE.fullmatch(report_sha256)
            or not isinstance(delta_sha256, str)
            or not _HEX_SHA256_RE.fullmatch(delta_sha256)
            or delta_sha256 != delta_payload_sha256(sib_delta)
        ):
            skipped.append({"path": str(candidate), "reason": "audit_not_passed"})
            continue

        sib_shard_index = sib_prov.get("shard_index")
        sib_shard_count = sib_prov.get("shard_count")
        if (
            isinstance(sib_shard_index, bool)
            or not isinstance(sib_shard_index, int)
            or filename_shard != sib_shard_index
        ):
            skipped.append({
                "path": str(candidate),
                "reason": "filename_shard_mismatch",
            })
            continue

        if (
            isinstance(sib_shard_count, bool)
            or not isinstance(sib_shard_count, int)
            or sib_shard_count != ref_shard_count
            or sib_shard_index < 0
            or sib_shard_index >= sib_shard_count
        ):
            skipped.append({
                "path": str(candidate),
                "reason": "shard_count_mismatch",
            })
            continue

        if sib_shard_index in seen_shards:
            skipped.append({
                "path": str(candidate),
                "reason": "duplicate_shard_index",
            })
            continue

        if sib_prov.get("firmware_sha256") != ref_firmware:
            skipped.append({
                "path": str(candidate),
                "reason": "firmware_mismatch",
            })
            continue

        try:
            sib_base_canonical = canonical(
                normalize_corpus(dict(sib_delta.get("base") or {}))
            )
        except (ChainCorpusError, TypeError, ValueError):
            skipped.append({"path": str(candidate), "reason": "base_mismatch"})
            continue
        if sib_base_canonical != ref_base_canonical:
            skipped.append({"path": str(candidate), "reason": "base_mismatch"})
            continue

        if sib_prov.get("campaign_sha256") != ref_campaign:
            skipped.append({
                "path": str(candidate),
                "reason": "campaign_mismatch",
            })
            continue

        seen_shards.add(sib_shard_index)
        accepted.append((sib_shard_index, name, candidate, sib_delta))

    accepted.sort(key=lambda item: (item[0], item[1]))
    out_paths = [item[2] for item in accepted]
    out_deltas = [item[3] for item in accepted]
    return out_paths, out_deltas, skipped

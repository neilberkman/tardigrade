# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Merge recovery search reports offline, replaying discovery over recorded edges."""

from __future__ import annotations

import copy
import json
import os
import re
import tempfile
from pathlib import Path
from collections import defaultdict
from types import SimpleNamespace

from audit_report import (
    apply_complete_state_search_policy,
    compute_region_breakdown, compute_verdict,
    normalize_legacy_mram_fault_evidence_row, ownership_plan_for_report,
    qualify_ownership_verdict, summarize_runtime_sweep,
)
from chain_corpus import corpus_policy_failure, count_approximate_records
from fault_classification import (
    _effective_boot_result, result_is_infrastructure_error, result_is_skipped,
    result_is_timeout, result_issue_reasons,
)
from fault_inject import MetadataFaultRegion
from profile_loader import ExpectConfig
from recovery_search import (
    RecoveryStateExplorer,
    _VIRTUAL_PARENT_BASE,
    add_equivalent_chain,
    format_chain,
    format_cut,
)
from recovery_search_shard import (
    call_context_partition_key,
    chain_key,
    partition_key_owner,
    state_owner,
)
from report_security_status import attach_security_aggregate


INPUTS = ("firmware_sha256", "profile_sha256", "tardigrade_revision", "renode_version", "shard_count")


def portable_report_context(context):
    """Remove shard-local paths that do not affect offline replay."""
    context = copy.deepcopy(context)
    scope = context.get("recovery_coverage_scope")
    if isinstance(scope, dict):
        scope.pop("elf_path", None)
    return context


def ordered_shards(reports):
    by_index = {}
    inputs = {}
    shard_partition = None
    for report in reports:
        shard = report.get("state_search_shard")
        if not isinstance(shard, dict):
            raise ValueError("expected an audit report containing state_search_shard")
        index, count = shard.get("shard_index"), shard.get("shard_count")
        if type(count) is not int or count < 2 or type(index) is not int or not 0 <= index < count:
            raise ValueError(f"invalid shard_index {index} for shard_count {count}")
        current_partition = shard.get("shard_partition", "state_identity")
        if current_partition not in ("state_identity", "call_context"):
            raise ValueError(
                f"shard {index} has invalid shard_partition {current_partition!r}"
            )
        if shard_partition is not None and current_partition != shard_partition:
            raise ValueError(f"shard {index} mismatched shard_partition")
        shard_partition = current_partition
        for field in INPUTS:
            value = shard.get(field)
            if field != "shard_count" and (not isinstance(value, str) or not value.strip()):
                raise ValueError(f"shard {index} missing {field}")
            if field.endswith("sha256") and not re.fullmatch("[a-f0-9]{64}", value):
                raise ValueError(f"shard {index} invalid {field}")
            if field == "tardigrade_revision" and not re.fullmatch("[a-f0-9]{40}|(?:source-sha256:)?[a-f0-9]{64}", value):
                raise ValueError(f"shard {index} invalid {field}")
            if field in inputs and inputs[field] != value:
                raise ValueError(f"shard {index} mismatched {field}")
            inputs[field] = value
        if index in by_index:
            raise ValueError(f"duplicate shard {index}")
        if isinstance(shard.get("report_context"), dict):
            shard["report_context"] = portable_report_context(
                shard["report_context"]
            )
        if by_index:
            reference = next(iter(by_index.values()))["state_search_shard"]
            for field in ("max_cuts", "max_new_states", "cross_check_every", "report_context"):
                if shard.get(field) != reference.get(field):
                    raise ValueError(f"shard {index} mismatched {field}")
        by_index[index] = report
    if not by_index:
        raise ValueError("no shard reports")
    for index in range(inputs["shard_count"]):
        if index not in by_index:
            raise ValueError(f"missing shard {index}")
    if shard_partition != "state_identity":
        inputs["shard_partition"] = shard_partition
    return [by_index[i] for i in sorted(by_index)], inputs


class StateID(str):
    """The explorer only needs identity during offline traversal."""

    def identity_hex(self):
        return str(self)


MERGEABLE_STOPPED_REASONS = (
    "complete",
    "max_new_states",
    "max_wall_time_s",
    "coverage_plateau",
)


def _mergeable_non_complete_reasons():
    return tuple(r for r in MERGEABLE_STOPPED_REASONS if r != "complete")


def collect_edges(target, edges, include_corpus_key=False):
    for cut, identity in edges:
        if not isinstance(identity, str) or not re.fullmatch("[0-9a-f]{64}", identity):
            raise ValueError(f"invalid persistent state identity {identity!r}")
        op = {"kind": cut["operation"], "operation_index": cut["operation_index"],
              "sequence": cut["trace_sequence"], "offset": int(cut["address"], 16),
              "target": StateID(identity)}
        if "tier_key" in cut:
            op["tier_key"] = list(cut["tier_key"])
        if "region_tier" in cut:
            op["region_tier"] = str(cut["region_tier"])
        if "write_site" in cut:
            op["write_site"] = list(cut["write_site"])
        if "pc" in cut:
            op["pc"] = str(cut["pc"])
        if "call_context" in cut:
            op["call_context"] = str(cut["call_context"])
        if include_corpus_key and "corpus_key" in cut:
            op["corpus_key"] = copy.deepcopy(cut["corpus_key"])
        if target.setdefault(op["sequence"], op) != op:
            raise ValueError(f"conflicting trace operation at {cut['address']}")


def trace(edges):
    return tuple(edges[i] for i in sorted(edges))


class RecordedSearch(RecoveryStateExplorer):
    """Feed the original breadth-first traversal state IDs and observed boot results."""

    _normalize_trace = staticmethod(tuple)

    def __init__(self, reports):
        self.has_trace_counts = all("first_cut_traces" in r["summary"]["runtime_sweep"]["recovery_state_search"]
                                    for r in reports)
        self.trace_counts = {}
        self.missing = {}
        self.rows = {}
        self.edges = defaultdict(dict)
        self.filters = {}
        self.terminal = {}
        self.checks = {}
        self.chain_owners = {}
        self.stops = {}
        self.incomplete_frontier = {}
        self.generation_two_owner = {}
        self.read_set_reused = {}
        self.read_set_chain_meta = {}
        self.read_set_row_meta = {}
        self._virtual_parent_traces = {}
        self._pending_read_set_chains = defaultdict(list)
        self.shard_partition = reports[0]["state_search_shard"].get(
            "shard_partition", "state_identity"
        )
        first_search_summary = reports[0]["summary"]["runtime_sweep"][
            "recovery_state_search"
        ]
        order = str(
            first_search_summary.get("order") or "breadth_first"
        ).strip().lower()
        if (
            self.shard_partition == "call_context"
            and order in ("coverage_guided", "best_first")
        ):
            raise ValueError(
                "call_context shard_partition requires breadth_first or write_site order"
            )
        max_boots_without_new_coverage = first_search_summary.get(
            "max_boots_without_new_coverage"
        )
        for report in reports[1:]:
            other_summary = report["summary"]["runtime_sweep"][
                "recovery_state_search"
            ]
            other_order = str(
                other_summary.get("order") or "breadth_first"
            ).strip().lower()
            if other_order != order:
                raise ValueError("shards disagree on order")
            if (
                other_summary.get("max_boots_without_new_coverage")
                != max_boots_without_new_coverage
            ):
                raise ValueError("shards disagree on max_boots_without_new_coverage")
        self.generation_two_partition_key = {}
        self.partition_key_candidates = defaultdict(set)
        self.write_site_partition = {}
        self.write_site_partition_observations = defaultdict(dict)
        roots = {}
        for report in reports:
            part = report["state_search_shard"]
            index = part["shard_index"]
            summary = report["summary"]["runtime_sweep"]["recovery_state_search"]
            reason = summary["stopped_reason"]
            projection = summary.get("frontier_projection") or {}
            if projection.get("complete") is False:
                self.incomplete_frontier[index] = projection
            if reason != "complete":
                if reason not in _mergeable_non_complete_reasons():
                    raise ValueError(f"shard {index} has unknown stopped_reason {reason}")
                self.stops[index] = reason
            collect_edges(
                roots,
                part["roots"],
                include_corpus_key=self.shard_partition == "call_context",
            )
            for key, check in part["cross_checks"]:
                self.record_check(index, tuple(key), check)
            rows = [
                r for r in report["runtime_sweep_results"]
                if "recovery_state_search" in r and not r.get("corpus_replay_step")
            ]
            corpus_summary = summary.get("corpus") or {}
            exploration_boots = int(corpus_summary.get("exploration_boots", summary["states_booted"]))
            if len(rows) != exploration_boots:
                raise ValueError(f"shard {index} is missing boot records")
            roots_by_cut = {chain_key(r["recovery_state_search"]["chain"]["cuts"]):
                            r["recovery_state_search"]["state_identity"] for r in rows
                            if r["recovery_state_search"]["generation"] == 1}
            for sizes in summary.get("first_cut_traces", ()):
                cut_key = chain_key([sizes["first_cut"]])
                if cut_key not in roots_by_cut and reason != "complete":
                    continue
                identity = roots_by_cut[cut_key]
                counts = (sizes["trace_operations"], sizes["generation_two_candidates"])
                if self.trace_counts.setdefault(identity, counts) != counts:
                    raise ValueError(f"shards disagree on first-cut trace counts for {identity}")
            for row in rows:
                self.record(row, part, report["expect"]["control_outcome"])
            for v_entry in part.get("read_set_expansions") or ():
                self.record_read_set_expansion(v_entry, part)
        self.count = len(reports)
        if self.write_site_partition and not self.stops:
            expected_shards = set(range(self.count))
            for key, observations in self.write_site_partition_observations.items():
                if set(observations) != expected_shards:
                    raise ValueError(
                        "write_site partition is missing shard evidence for {}".format(
                            key
                        )
                    )
                owned = [
                    index
                    for index, observation in observations.items()
                    if observation[0]
                ]
                if len(owned) != 1:
                    raise ValueError(
                        "write_site partition has {} owners for {}".format(
                            len(owned), key
                        )
                    )
            ranked = sorted(self.write_site_partition.values())
            if [item[0] for item in ranked] != list(range(len(ranked))):
                raise ValueError("write_site partition ranks are not contiguous")
            if self.shard_partition == "state_identity":
                owners = {}
                for _rank, owner, child in ranked:
                    expected = owners.setdefault(child, len(owners) % self.count)
                    if owner != expected:
                        raise ValueError(
                            "write_site partition has an invalid owner for state {}".format(
                                child
                            )
                        )
        if self.shard_partition == "call_context":
            for child, partition_key in self.generation_two_partition_key.items():
                if partition_key not in self.partition_key_candidates[child]:
                    raise ValueError(
                        "call_context partition key does not identify a chain for state {}".format(
                            child
                        )
                    )
        operations = trace(roots)
        control_coverage = ()
        for row in reports[0].get("runtime_sweep_results") or ():
            if isinstance(row, dict) and row.get("is_control"):
                cov = row.get("recovery_coverage")
                if isinstance(cov, dict) and isinstance(cov.get("executed_pcs"), list):
                    control_coverage = tuple(cov["executed_pcs"])
                break
        report_ctx = part.get("report_context") if isinstance(part.get("report_context"), dict) else {}
        super().__init__(
            initial_state=None, calibration_operations=operations,
            first_cuts=[(op["kind"], op["operation_index"]) for op in operations],
            max_cuts=part["max_cuts"], max_new_states=part["max_new_states"],
            max_wall_time_s=1, clock=lambda: 0, boot_state=self.read_boot,
            page_size=report_ctx.get("page_size", 4096),
            recovery_fault_types=("power_loss", "interrupted_erase"),
            cross_check_every=part.get("cross_check_every", 1),
            order=order,
            max_boots_without_new_coverage=max_boots_without_new_coverage,
            initial_coverage=control_coverage,
            slots=report_ctx.get("slots"),
            critical_regions=report_ctx.get("critical_regions") or (),
            metadata_regions=report_ctx.get("metadata_regions") or (),
        )

    def record_check(self, index, key, check):
        if not isinstance(check, dict) or check.get("matched") is not True or check.get("infrastructure_error"):
            raise ValueError(f"shard {index} has no positive cross-check evidence for {key}")
        self.checks[key] = check

    def record_chain_owner(self, index, cuts):
        key = chain_key(cuts)
        previous = self.chain_owners.setdefault(key, index)
        if previous != index:
            raise ValueError(
                "shards disagree on owner for chain {}".format(key)
            )

    def record(self, row, part, expected):
        meta = row["recovery_state_search"]
        identity = meta["state_identity"]
        previous = self.rows.get(identity)
        if previous:
            def outcome(r):
                return (r.get("boot_outcome"), r.get("boot_slot"), _effective_boot_result(r),
                        r.get("fault_class"), result_is_infrastructure_error(r), result_is_timeout(r),
                        result_is_skipped(r), result_issue_reasons(r, expected))
            if outcome(previous) != outcome(row):
                raise ValueError(f"conflicting outcomes for state {identity} in shard {part['shard_index']}")
        def order(r):
            m = r["recovery_state_search"]
            return m["generation"], chain_key(m["chain"]["cuts"])
        if previous is None or order(row) < order(previous):
            self.rows[identity] = row
        if int(meta["generation"]) >= 2:
            self.record_chain_owner(part["shard_index"], meta["chain"]["cuts"])
        if isinstance(meta.get("read_set"), dict):
            prev_rs = self.read_set_row_meta.get(identity)
            if prev_rs is None or (
                not prev_rs.get("complete") and meta["read_set"].get("complete")
            ):
                self.read_set_row_meta[identity] = copy.deepcopy(meta["read_set"])
        for chain in [meta, *meta.get("equivalent_chains", [])]:
            chain_data = chain.get("chain", chain)
            cuts = chain_data.get("cuts")
            if (
                isinstance(cuts, list)
                and len(cuts) >= 2
                and int(chain_data.get("cut_count", len(cuts))) >= 2
            ):
                self.record_chain_owner(part["shard_index"], cuts)
            if "cross_check" in chain:
                cuts = chain_data["cuts"]
                self.record_check(part["shard_index"], chain_key(cuts), chain["cross_check"])
            if chain is not meta and isinstance(chain, dict):
                reuse_kind = chain.get("reuse_kind")
                rs_state_id = chain.get("state_identity")
                rs_donor_id = chain.get("donor_state_identity") or identity
                if rs_state_id and reuse_kind in ("read_set", "exact"):
                    rs_state_id = str(rs_state_id)
                    rs_donor_id = str(rs_donor_id)
                    if isinstance(cuts, list) and cuts:
                        c_key = chain_key(cuts)
                        existing_cm = self.read_set_chain_meta.get(c_key)
                        cm = {
                            "reuse_kind": str(reuse_kind),
                            "state_identity": rs_state_id,
                            "donor_state_identity": rs_donor_id,
                        }
                        if chain.get("read_bytes") is not None:
                            cm["read_bytes"] = int(chain["read_bytes"])
                        if isinstance(chain.get("read_set_verification"), dict):
                            cm["read_set_verification"] = copy.deepcopy(
                                chain["read_set_verification"]
                            )
                        if existing_cm is None or (
                            "read_set_verification" not in existing_cm
                            and "read_set_verification" in cm
                        ):
                            self.read_set_chain_meta[c_key] = cm
                    existing_rs = self.read_set_reused.get(rs_state_id)
                    if existing_rs is None or (
                        reuse_kind == "read_set"
                        and (
                            existing_rs.get("read_bytes") is None
                            or (
                                "read_set_verification" not in existing_rs
                                and isinstance(chain.get("read_set_verification"), dict)
                            )
                        )
                    ):
                        info = {
                            "donor_state_identity": rs_donor_id,
                        }
                        if chain.get("read_bytes") is not None:
                            info["read_bytes"] = int(chain["read_bytes"])
                        elif existing_rs is not None and existing_rs.get("read_bytes") is not None:
                            info["read_bytes"] = existing_rs["read_bytes"]
                        if isinstance(chain.get("read_set_verification"), dict):
                            info["read_set_verification"] = copy.deepcopy(
                                chain["read_set_verification"]
                            )
                        elif existing_rs is not None and "read_set_verification" in existing_rs:
                            info["read_set_verification"] = existing_rs["read_set_verification"]
                        self.read_set_reused[rs_state_id] = info
        if "shard_depth_excluded" in row:
            self.terminal[identity] = row["shard_depth_excluded"]
        expansion = row.get("shard_expansion")
        if expansion is not None:
            self._record_expansion(
                identity,
                int(meta["generation"]),
                meta["chain"]["cuts"],
                expansion,
                part,
            )

    def record_read_set_expansion(self, entry, part):
        if not isinstance(entry, dict):
            raise ValueError(
                f"invalid read_set_expansion entry in shard {part['shard_index']}"
            )
        identity = str(entry["state_identity"])
        donor_id = str(entry["donor_state_identity"])
        generation = int(entry["generation"])
        cuts = list((entry.get("chain") or {}).get("cuts") or ())
        self.read_set_reused.setdefault(
            identity, {"donor_state_identity": donor_id}
        )
        if "shard_depth_excluded" in entry:
            self.terminal[identity] = entry["shard_depth_excluded"]
        expansion = entry.get("shard_expansion")
        if expansion is not None:
            self._record_expansion(identity, generation, cuts, expansion, part)

    def _record_expansion(self, identity, generation, cuts, expansion, part):
        if generation == 1:
            for field, owned in (("edges", True), ("peer_edges", False)):
                for cut, child in expansion.get(field, ()):
                    owner = state_owner(child, part["shard_count"])
                    if self.shard_partition == "call_context":
                        partition_key = cut.get("shard_partition_key")
                        partition_owner = cut.get("shard_partition_owner")
                        if (
                            type(partition_owner) is not int
                            or not 0 <= partition_owner < part["shard_count"]
                            or partition_key_owner(
                                partition_key, part["shard_count"]
                            ) != partition_owner
                            or (partition_owner == part["shard_index"]) is not owned
                        ):
                            raise ValueError(
                                "invalid call_context partition edge in shard {}".format(
                                    part["shard_index"]
                                )
                            )
                        candidate_key = call_context_partition_key([
                            *cuts, cut,
                        ])
                        self.partition_key_candidates[child].add(candidate_key)
                        previous_key = self.generation_two_partition_key.setdefault(
                            child, partition_key
                        )
                        if previous_key != partition_key:
                            raise ValueError(
                                "shards disagree on call_context partition key for state {}".format(
                                    child
                                )
                            )
                        previous_owner = self.generation_two_owner.setdefault(
                            child, partition_owner
                        )
                        if previous_owner != partition_owner:
                            raise ValueError(
                                "shards disagree on call_context owner for state {}".format(
                                    child
                                )
                            )
                        owner = partition_owner
                    if "write_site_partition_owner" in cut:
                        owner = cut.get("write_site_partition_owner")
                        rank = cut.get("write_site_partition_rank")
                        if (
                            type(owner) is not int
                            or not 0 <= owner < part["shard_count"]
                            or type(rank) is not int
                            or rank < 0
                            or (owner == part["shard_index"]) is not owned
                        ):
                            raise ValueError(
                                "invalid write_site partition edge in shard {}".format(
                                    part["shard_index"]
                                )
                            )
                        previous_owner = self.generation_two_owner.setdefault(
                            child, owner
                        )
                        if previous_owner != owner:
                            raise ValueError(
                                "shards disagree on write_site owner for state {}".format(
                                    child
                                )
                            )
                        key = (identity, int(cut["trace_sequence"]))
                        partition = (rank, owner, child)
                        previous = self.write_site_partition.setdefault(
                            key, partition
                        )
                        if previous != partition:
                            raise ValueError(
                                "shards disagree on write_site partition rank for {}".format(
                                    key
                                )
                            )
                        observations = self.write_site_partition_observations[key]
                        if part["shard_index"] in observations:
                            raise ValueError(
                                "duplicate write_site partition edge in shard {}".format(
                                    part["shard_index"]
                                )
                            )
                        observations[part["shard_index"]] = (owned, partition)
                    elif (
                        self.shard_partition == "state_identity"
                        and owned
                        and state_owner(child, part["shard_count"])
                        != part["shard_index"]
                    ):
                        raise ValueError(
                            "foreign generation-two candidate in shard {}".format(
                                part["shard_index"]
                            )
                        )
                    self.record_chain_owner(
                        owner, [*cuts, cut]
                    )
        collect_edges(
            self.edges[identity], expansion["edges"],
            include_corpus_key=self.shard_partition == "call_context",
        )
        collect_edges(
            self.edges[identity], expansion.get("peer_edges", []),
            include_corpus_key=self.shard_partition == "call_context",
        )
        self.terminal.setdefault(identity, len(self.edges[identity]))
        # Overlapping boots see the same trace. A wall limit can leave
        # one runner with a shorter prefix of that trace.
        old_type, old_addr = self.filters.get(identity, (0, 0))
        self.filters[identity] = (max(old_type, expansion["excluded_by_fault_type"]),
                                  max(old_addr, expansion["excluded_by_address"]))

    def read_boot(self, state, chain, generation):
        local_fields = {"recovery_state_search_summary", "recovery_state_search",
                        "shard_expansion", "shard_depth_excluded"}
        row = {k: copy.deepcopy(v) for k, v in self.rows[state].items() if k not in local_fields}
        if generation == self.max_cuts:
            self.summary["recovery_operations_excluded_by_max_cuts"] += self.terminal.get(state, 0)
            return row, ()
        if (
            state not in self.filters
            and "max_wall_time_s" not in self.stops.values()
            and not (self.order == "best_first" and self.stops)
        ):
            raise ValueError(f"missing expansion for state {state}")
        excluded_type, excluded_addr = self.filters.get(state, (0, 0))
        self.summary["recovery_operations_excluded_by_fault_type"] += excluded_type
        self.summary["recovery_operations_excluded_by_address"] += excluded_addr
        self.summary["recovery_operations_seen"] += excluded_type + excluded_addr
        return row, trace(self.edges[state])

    def _first_cut_traces(self, results):
        if self.has_trace_counts:
            return super()._first_cut_traces(results)
        return []

    def _trace_counts(self, index):
        identity = self.results[index]["recovery_state_search"]["state_identity"]
        return self.trace_counts.get(identity, (0, 0))

    def _expand(self, frames, selected, counts, preview=False):
        if preview:
            self._merged_projection_steps += 1
        if self.order in ("best_first", "write_site"):
            return super()._expand(frames, selected, counts, preview)
        parent, index, _, _ = frames.popleft()
        operations, _ = self._source(parent)
        op = operations[index]
        if index + 1 < len(operations):
            frames.appendleft((parent, index + 1, None, 0))
        elif not preview and parent is not None and parent in self._parent_cov:
            psig = self._parent_cov[parent]["entry"].get("coverage_signature", ())
            if psig:
                self._expanded_signatures.add(psig)
        self._selected(op, parent is None, selected, counts)
        return parent, index, op["target"]

    def _omitted_visits(self, reason, selected, summary):
        self._merged_projection_steps = 0
        candidates = 0
        for visit in super()._omitted_visits(reason, selected, summary):
            candidates += 1
            yield visit
        if self.incomplete_frontier and "frontier_projection" not in summary:
            # The replay exhausted its recorded edges, but one or more shards
            # stopped recording preview edges first.  Durable discovery edges
            # are sufficient for every boot; preview-derived counters cover
            # only the recorded prefix and therefore remain lower bounds.
            stopped_reason = (
                "time_limit"
                if any(p.get("stopped_reason") == "time_limit"
                       for p in self.incomplete_frontier.values())
                else "step_limit"
            )
            summary["frontier_projection"] = {
                "complete": False,
                "stopped_reason": stopped_reason,
                "expansion_steps": self._merged_projection_steps,
                "candidates_examined": candidates,
            }

    def _parent_trace(self, parent):
        if parent in self._virtual_parent_traces:
            return self._virtual_parent_traces[parent]
        return super()._parent_trace(parent)

    def _needs_boot(self, parent, state):
        if state in self._seen or state in self._read_set_seen:
            return False
        if state not in self.rows and state in self.read_set_reused:
            return False
        return super()._needs_boot(parent, state)

    def _attach_donor_chain(self, donor_id, chain, checked, extra):
        donor_row = self._seen.get(donor_id)
        if donor_row is not None:
            add_equivalent_chain(donor_row, chain, checked, extra=extra)
        else:
            self._pending_read_set_chains[donor_id].append((chain, checked, extra))

    def _enqueue_recorded_virtual_parent(
        self, state, chain, generation, donor_id, parent=None, index=None
    ):
        if int(generation) >= self.max_cuts:
            self.summary["recovery_operations_excluded_by_max_cuts"] += self.terminal.get(state, 0)
            return False
        if (
            state not in self.filters
            and state not in self.edges
            and "max_wall_time_s" not in self.stops.values()
            and not (self.order == "best_first" and self.stops)
        ):
            raise ValueError(f"missing expansion for read-set reused state {state}")
        excluded_type, excluded_addr = self.filters.get(state, (0, 0))
        self.summary["recovery_operations_excluded_by_fault_type"] += excluded_type
        self.summary["recovery_operations_excluded_by_address"] += excluded_addr
        self.summary["recovery_operations_seen"] += excluded_type + excluded_addr
        ops = trace(self.edges[state]) if state in self.edges else ()
        if not ops:
            return False
        vid = _VIRTUAL_PARENT_BASE + len(self._read_set_virtual_parents)
        donor_idx = self._state_result_index.get(donor_id, -1)
        self._read_set_virtual_parents[vid] = {
            "donor_index": int(donor_idx),
            "donor_identity": str(donor_id),
            "generation": int(generation),
            "state_identity": str(state),
            "chain": format_chain(chain),
            "reused": True,
            "reuse_kind": "read_set",
        }
        self._virtual_parent_traces[vid] = ops
        self._frames.append((vid, 0, None, 0))
        if donor_idx in self._parent_cov:
            donor_node = self._parent_cov[donor_idx]
            self._parent_cov[vid] = {
                "entry": dict(donor_node["entry"]),
                "generation": int(generation),
                "children_booted": 0,
                "productive_children": 0,
                "failure_children": 0,
                "child_stall": 0,
                "bf_stall": 0,
            }
        if self.order == "best_first" and index is not None:
            self._state_tier[str(state)] = self._cut_region_tier(parent, index)
        return True

    def _visit(self, parent, index, state):
        if state not in self._seen:
            operations, prefix = self._source(parent)
            operation = operations[index]
            chain = prefix + (format_cut(operation, self.flash_base),)
            generation = len(chain)
            ordinal = None
            if generation > 2:
                ordinal = self._deeper_cross_check_candidates + 1
            prior_rs = self._read_set_seen.get(state)
            if prior_rs is not None:
                donor_id = str(prior_rs["donor_identity"])
                checked = None
                if ordinal is not None:
                    checked = self._maybe_cross_check(
                        state, chain, generation, operation, ordinal
                    )
                    self._deeper_cross_check_candidates = ordinal
                if generation < self.max_cuts and not prior_rs.get("expanded"):
                    prior_rs["expanded"] = self._enqueue_recorded_virtual_parent(
                        state, chain, generation, donor_id, parent, index
                    )
                self._count_reuse(self.summary, chain, reuse_kind="exact")
                self._attach_donor_chain(
                    donor_id,
                    chain,
                    checked,
                    {
                        "reuse_kind": "exact",
                        "state_identity": str(state),
                        "donor_state_identity": donor_id,
                    },
                )
                return
            if state not in self.rows and state in self.read_set_reused:
                rs_info = self.read_set_reused[state]
                donor_id = str(rs_info["donor_state_identity"])
                if donor_id not in self.rows:
                    raise ValueError(
                        f"missing read-set donor state {donor_id} for {state}"
                    )
                checked = None
                if ordinal is not None:
                    checked = self._maybe_cross_check(
                        state, chain, generation, operation, ordinal
                    )
                    self._deeper_cross_check_candidates = ordinal
                self._count_reuse(self.summary, chain, reuse_kind="read_set")
                expanded = self._enqueue_recorded_virtual_parent(
                    state, chain, generation, donor_id, parent, index
                )
                self._read_set_seen[state] = {
                    "donor_index": self._state_result_index.get(donor_id, -1),
                    "donor_identity": donor_id,
                    "generation": int(generation),
                    "expanded": bool(expanded),
                }
                chain_meta = self.read_set_chain_meta.get(chain_key(chain)) or {}
                extra = {
                    "reuse_kind": "read_set",
                    "state_identity": str(state),
                    "donor_state_identity": donor_id,
                }
                read_bytes = chain_meta.get("read_bytes", rs_info.get("read_bytes"))
                if read_bytes is not None:
                    extra["read_bytes"] = int(read_bytes)
                verif = chain_meta.get(
                    "read_set_verification", rs_info.get("read_set_verification")
                )
                if isinstance(verif, dict):
                    extra["read_set_verification"] = copy.deepcopy(verif)
                self._attach_donor_chain(donor_id, chain, checked, extra)
                return
        return super()._visit(parent, index, state)

    def _boot(self, state, chain, generation, operation=None, cross_check_ordinal=None):
        if state not in self.rows:
            if (
                generation == 2
                and self.shard_partition == "call_context"
                and state not in self.generation_two_owner
            ):
                raise ValueError(
                    "missing call_context partition evidence for state {}".format(state)
                )
            owner = self.generation_two_owner.get(state, state_owner(state, self.count))
            reason = self.stops.get(owner) if generation == 2 else None
            if not self.stops or (
                generation == 2 and reason is None and self.order != "best_first"
            ):
                raise ValueError(f"missing boot result for state {state}")
            if state not in self.missing:
                reason = reason or ("max_wall_time_s" if "max_wall_time_s" in self.stops.values()
                                    else "coverage_plateau" if "coverage_plateau" in self.stops.values()
                                    and "max_new_states" not in self.stops.values()
                                    else "max_new_states")
                field = ("states_excluded_by_wall_time" if reason == "max_wall_time_s"
                         else "states_excluded_by_coverage_plateau" if reason == "coverage_plateau"
                         else "states_excluded_by_max_new_states")
                self.summary[field] += 1
                self.missing[state] = reason
            return None
        booted = super()._boot(state, chain, generation, operation, cross_check_ordinal)
        row = self._seen.get(state)
        if row is not None:
            if state in self.read_set_row_meta:
                row["recovery_state_search"]["read_set"] = copy.deepcopy(
                    self.read_set_row_meta[state]
                )
            donor_idx = self._state_result_index.get(state, -1)
            for rs_meta in self._read_set_seen.values():
                if rs_meta.get("donor_identity") == state:
                    rs_meta["donor_index"] = donor_idx
            for v_meta in self._read_set_virtual_parents.values():
                if v_meta.get("donor_identity") == state:
                    v_meta["donor_index"] = donor_idx
            for pending_chain, pending_check, pending_extra in self._pending_read_set_chains.pop(
                state, ()
            ):
                add_equivalent_chain(
                    row, pending_chain, pending_check, extra=pending_extra
                )
        return booted

    def run(self, on_progress=None, preflight_exhausted=False):
        states, summary = super().run(on_progress, preflight_exhausted)
        if self._pending_read_set_chains and not self.stops:
            raise ValueError(
                f"missing read-set donor boot for {sorted(self._pending_read_set_chains)}"
            )
        return states, summary

    def _maybe_cross_check(self, state, chain, generation, operation, selection_ordinal=None):
        selected = (
            int(selection_ordinal)
            if selection_ordinal is not None
            else self.summary["states_booted"] + 1
        )
        if (
            generation < 2
            or self.cross_check_every <= 0
            or (
                self.summary["cross_checks_run"] > 0
                and selected % self.cross_check_every != 0
            )
        ):
            return None
        check = self.checks.get(chain_key(chain))
        if check is None:
            key = chain_key(chain)
            if not self.stops:
                raise ValueError(f"missing cross-check evidence for {key}")
            owner = self.chain_owners.get(key)
            if owner is None and generation > 2:
                for prefix_length in range(len(chain) - 1, 1, -1):
                    owner = self.chain_owners.get(
                        chain_key(chain[:prefix_length])
                    )
                    if owner is not None:
                        break
            if owner is None and generation == 2:
                owner = self.generation_two_owner.get(
                    state, state_owner(state, self.count)
                )
            if owner not in self.stops:
                raise ValueError(f"missing cross-check evidence for {key}")
            self.summary.setdefault("cross_checks_skipped_by_budget", 0)
            self.summary["cross_checks_skipped_by_budget"] += 1
            return None
        self.summary["cross_checks_run"] += 1
        self.summary["cross_checks_passed"] += 1
        return check


def merge_corpus_reports(reports, exploration_boots):
    parts = [report["summary"].get("chain_corpus") for report in reports]
    if all(part is None for part in parts):
        return None, None
    if any(part is None for part in parts):
        raise ValueError("shards disagree on whether a chain corpus was used")
    assignments = {part.get("replay_shard") for part in parts}
    if len(assignments) != 1:
        raise ValueError("shards have different chain corpus replay assignments")
    assignment = assignments.pop()
    if assignment == "all":
        replay_index = 0
    elif type(assignment) is int and 0 <= assignment < len(parts):
        replay_index = assignment
    else:
        raise ValueError("invalid chain corpus replay shard {!r}".format(assignment))
    first = parts[replay_index]
    for index, part in enumerate(parts):
        should_replay = assignment == "all" or index == assignment
        if part.get("replayed_here") is not should_replay:
            raise ValueError(f"shard {index} has no valid chain corpus replay assignment")
        for field in ("base_sha256", "policy"):
            if part[field] != first[field]:
                raise ValueError(f"shard {index} has a different chain corpus {field}")
    if assignment == "all":
        reference = {
            str(entry.get("entry_id")): entry.get("classification")
            for entry in first["summary"].get("entries", ())
        }
        for index, part in enumerate(parts[1:], 1):
            current = {
                str(entry.get("entry_id")): entry.get("classification")
                for entry in part["summary"].get("entries", ())
            }
            for entry_id in sorted(set(reference) | set(current)):
                if reference.get(entry_id) != current.get(entry_id):
                    raise ValueError(
                        "chain corpus replay shards disagree about entry {}: "
                        "shard 0 classified {!r}, shard {} classified {!r}".format(
                            entry_id, reference.get(entry_id), index, current.get(entry_id)
                        )
                    )
    merged = {key: copy.deepcopy(value) for key, value in first.items() if key != "delta"}
    merged["exploration_boots"] = exploration_boots
    merged_approx = count_approximate_records(
        merged.get("records") or (),
        policy=merged.get("policy"),
        summary=merged.get("summary"),
        entry_cut_counts=merged.get("entry_cut_counts"),
    )
    merged["entries_approximate"] = merged_approx
    merged["entries_not_found"] = int(merged.get("entries_not_found", 0) or 0)
    if isinstance(merged.get("summary"), dict):
        merged["summary"]["entries_approximate"] = merged_approx
        merged["summary"]["entries_not_found"] = merged["entries_not_found"]
    policy_errors = []
    for index, part in enumerate(parts):
        if part.get("replayed_here") is not True:
            continue
        failure = corpus_policy_failure(
            part["summary"], part["policy"], part.get("records") or (),
            entry_cut_counts=part.get("entry_cut_counts") or {},
        )
        if failure:
            policy_errors.append(
                "shard {}: {}".format(index, failure)
                if assignment == "all"
                else failure
            )
    error = "; ".join(policy_errors) or None
    if error:
        merged["policy_failure"] = error
    return merged, error


def merged_search_corpus(corpus):
    """Return the replay accounting block consumed by complete-search policy."""
    fields = (
        "entries_available",
        "configured",
        "replay_boots_counted_in_states_booted",
        "entries_replayed",
        "entries_approximate",
        "entries_not_found",
        "entries_deferred",
        "replay_boots",
        "prefix_boots_reused",
        "exploration_boots",
        "replay_elapsed_s",
        "records",
        "entry_cut_counts",
        "replayed_here",
    )
    return {
        field: copy.deepcopy(corpus[field])
        for field in fields
        if field in corpus
    }


def _merge_read_set_reuse_summaries(local_summaries, states, merged_summary):
    """Aggregate shard-local read_set_reuse summaries into the merged search summary."""
    raw = [s.get("read_set_reuse") for s in local_summaries]
    if all(item is None for item in raw):
        return None
    if any(not isinstance(item, dict) for item in raw):
        raise ValueError("shards disagree on read_set_reuse")
    requested_vals = {bool(item.get("requested", False)) for item in raw}
    if len(requested_vals) != 1:
        raise ValueError("shards disagree on read_set_reuse.requested")
    verify_vals = {item.get("verify_every") for item in raw}
    if len(verify_vals) != 1:
        raise ValueError("shards disagree on read_set_reuse.verify_every")
    untracked = []
    seen_untracked = set()
    for item in raw:
        for entry in item.get("untracked_regions") or ():
            key = json.dumps(entry, sort_keys=True)
            if key not in seen_untracked:
                seen_untracked.add(key)
                untracked.append(copy.deepcopy(entry))
    tracking_complete = all(bool(item.get("read_tracking_complete", True)) for item in raw)
    tracking_reason = next(
        (
            item.get("read_tracking_incomplete_reason")
            for item in raw
            if item.get("read_tracking_incomplete_reason")
        ),
        None,
    )
    determinism_verified = all(
        bool(item.get("determinism_verified", False)) for item in raw
    )
    active = all(bool(item.get("active", False)) for item in raw)
    refused_reason = (
        None
        if active
        else next(
            (item.get("refused_reason") for item in raw if item.get("refused_reason")),
            tracking_reason,
        )
    )
    read_bytes_rows = [
        int(row["recovery_state_search"]["read_set"]["read_bytes"])
        for row in states
        if isinstance(row.get("recovery_state_search", {}).get("read_set"), dict)
        and row["recovery_state_search"]["read_set"].get("complete") is True
        and row["recovery_state_search"]["read_set"].get("read_bytes") is not None
    ]
    if read_bytes_rows:
        entries_recorded = len(read_bytes_rows)
        total_read_bytes = sum(read_bytes_rows)
        max_read_bytes = max(read_bytes_rows)
    else:
        entries_recorded = max(int(item.get("entries_recorded", 0)) for item in raw)
        total_read_bytes = max(
            int(item.get("total_read_bytes_recorded", 0)) for item in raw
        )
        max_read_bytes = max(
            int(item.get("max_read_bytes_recorded", 0)) for item in raw
        )
    merged = {
        "requested": requested_vals.pop(),
        "active": active,
        "refused_reason": refused_reason,
        "read_tracking_complete": tracking_complete,
        "read_tracking_incomplete_reason": tracking_reason,
        "untracked_regions": untracked,
        "determinism_verified": determinism_verified,
        "verify_every": verify_vals.pop(),
        "entries_recorded": entries_recorded,
        "hits": int(merged_summary.get("states_reused_by_read_set", 0)),
        "verifications_run": sum(int(item.get("verifications_run", 0)) for item in raw),
        "verifications_passed": sum(
            int(item.get("verifications_passed", 0)) for item in raw
        ),
        "verifications_failed": sum(
            int(item.get("verifications_failed", 0)) for item in raw
        ),
        "total_read_bytes_recorded": total_read_bytes,
        "max_read_bytes_recorded": max_read_bytes,
    }
    for optional_key in ("observed_persistent_ranges", "immutable_region_sha256"):
        if any(optional_key in item for item in raw):
            vals = [item.get(optional_key) for item in raw]
            if any(v != vals[0] for v in vals[1:]):
                raise ValueError(f"shards disagree on read_set_reuse.{optional_key}")
            if vals[0] is not None:
                merged[optional_key] = copy.deepcopy(vals[0])
    last_mismatch = next(
        (item.get("last_mismatch") for item in raw if item.get("last_mismatch")),
        None,
    )
    if last_mismatch is not None:
        merged["last_mismatch"] = copy.deepcopy(last_mismatch)
    return merged


def _merge_snapshot_start_summaries(local_summaries):
    raw = [
        s.get("snapshot_start")
        for s in local_summaries
        if isinstance(s.get("snapshot_start"), dict)
        and s["snapshot_start"].get("requested")
    ]
    if not raw:
        return None
    first = copy.deepcopy(raw[0])
    fallback_any = any(bool(s.get("fallback_to_cold")) for s in raw)
    fallback_reason = next(
        (s.get("fallback_reason") for s in raw if s.get("fallback_reason")),
        None,
    )
    refused_reason = next(
        (s.get("refused_reason") for s in raw if s.get("refused_reason")),
        None,
    )
    earliest_read = next(
        (s.get("earliest_read") for s in raw if s.get("earliest_read") is not None),
        None,
    )
    snapshot_point = next(
        (s.get("snapshot_point") for s in raw if s.get("snapshot_point") is not None),
        None,
    )
    last_mismatch = next(
        (s.get("last_mismatch") for s in raw if s.get("last_mismatch") is not None),
        None,
    )
    fu_fallback_any = any(bool(s.get("followup_fallback_to_cold")) for s in raw)
    fu_fallback_reason = next(
        (
            s.get("followup_fallback_reason")
            for s in raw
            if s.get("followup_fallback_reason")
        ),
        None,
    )
    fu_refused_reason = next(
        (
            s.get("followup_refused_reason")
            for s in raw
            if s.get("followup_refused_reason")
        ),
        None,
    )
    fu_snapshot_point = next(
        (
            s.get("followup_snapshot_point")
            for s in raw
            if s.get("followup_snapshot_point") is not None
        ),
        None,
    )
    fu_earliest_read = next(
        (
            s.get("followup_earliest_read")
            for s in raw
            if s.get("followup_earliest_read") is not None
        ),
        None,
    )
    fu_last_mismatch = next(
        (
            s.get("followup_last_mismatch")
            for s in raw
            if s.get("followup_last_mismatch") is not None
        ),
        None,
    )
    fu_enabled = bool(first.get("followup_cycles_enabled", False))
    merged = {
        "requested": True,
        "active": bool(any(bool(s.get("active")) for s in raw) and not fallback_any),
        "scope": first.get(
            "scope", "cycle_0_and_followup" if fu_enabled else "cycle_0_only"
        ),
        "mode": first.get("mode", "auto"),
        "configured_address": first.get("configured_address"),
        "fallback_to_cold": fallback_any,
        "fallback_reason": fallback_reason,
        "refused_reason": refused_reason,
        "earliest_read": copy.deepcopy(earliest_read),
        "snapshot_point": copy.deepcopy(snapshot_point),
        "variants_captured": max(int(s.get("variants_captured", 0) or 0) for s in raw),
        "variants_refused": max(int(s.get("variants_refused", 0) or 0) for s in raw),
        "snapshot_boots": sum(int(s.get("snapshot_boots", 0) or 0) for s in raw),
        "cold_boots": sum(int(s.get("cold_boots", 0) or 0) for s in raw),
        "verify_every": int(first.get("verify_every", 10) or 10),
        "verifications_run": sum(int(s.get("verifications_run", 0) or 0) for s in raw),
        "verifications_passed": sum(int(s.get("verifications_passed", 0) or 0) for s in raw),
        "verifications_failed": sum(int(s.get("verifications_failed", 0) or 0) for s in raw),
        "followup_cycles_enabled": fu_enabled,
        "followup_active": bool(
            any(bool(s.get("followup_active")) for s in raw)
            and not fu_fallback_any
            and not fallback_any
        ),
        "followup_fallback_to_cold": fu_fallback_any,
        "followup_fallback_reason": fu_fallback_reason,
        "followup_refused_reason": fu_refused_reason,
        "followup_snapshot_point": copy.deepcopy(fu_snapshot_point),
        "followup_variants_captured": max(
            int(s.get("followup_variants_captured", 0) or 0) for s in raw
        ),
        "followup_variants_refused": max(
            int(s.get("followup_variants_refused", 0) or 0) for s in raw
        ),
        "followup_snapshot_boots": sum(
            int(s.get("followup_snapshot_boots", 0) or 0) for s in raw
        ),
        "followup_cold_boots": sum(
            int(s.get("followup_cold_boots", 0) or 0) for s in raw
        ),
        "followup_verifications_run": sum(
            int(s.get("followup_verifications_run", 0) or 0) for s in raw
        ),
        "followup_verifications_passed": sum(
            int(s.get("followup_verifications_passed", 0) or 0) for s in raw
        ),
        "followup_verifications_failed": sum(
            int(s.get("followup_verifications_failed", 0) or 0) for s in raw
        ),
        "capture_wall_s": round(
            sum(float(s.get("capture_wall_s", 0.0) or 0.0) for s in raw), 6
        ),
        "verification_wall_s": round(
            sum(float(s.get("verification_wall_s", 0.0) or 0.0) for s in raw), 6
        ),
    }
    if first.get("observed_persistent_ranges"):
        merged["observed_persistent_ranges"] = copy.deepcopy(
            first["observed_persistent_ranges"]
        )
    if first.get("immutable_region_sha256"):
        merged["immutable_region_sha256"] = str(first["immutable_region_sha256"])
    if last_mismatch is not None:
        merged["last_mismatch"] = copy.deepcopy(last_mismatch)
    if fu_earliest_read is not None:
        merged["followup_earliest_read"] = copy.deepcopy(fu_earliest_read)
    if fu_last_mismatch is not None:
        merged["followup_last_mismatch"] = copy.deepcopy(fu_last_mismatch)
    return merged


def merge_reports(reports):
    reports, inputs = ordered_shards(reports)
    first = reports[0]
    search = RecordedSearch(reports)
    states, summary = search.run()
    if not search.has_trace_counts:
        summary.pop("first_cut_traces")
    local = [r["summary"]["runtime_sweep"]["recovery_state_search"] for r in reports]
    for key, value in local[0].items():
        if (key.startswith("calibration_") or key.endswith(("_out_of_range", "_selected"))
                or key in ("deferred_tracking_base", "recovery_tracking_start_address", "first_cut_mode", "cross_check_every")):
            if any(s.get(key) != value for s in local[1:]):
                raise ValueError(f"shards disagree on {key}")
            summary[key] = value
    if "recovery_boots_reaching_deferred_gate" in local[0]:
        for reached, key in [(True, "recovery_boots_reaching_deferred_gate"),
                             (False, "recovery_boots_before_deferred_gate")]:
            summary[key] = sum(r.get("recovery_tracking_gate", {}).get("reached") is reached for r in states)
    if search.stops:
        summary["complete"] = False
        summary["unique_states_seen"] += len(search.missing)
        summary["stopped_reason"] = ("max_wall_time_s" if "max_wall_time_s" in search.stops.values()
                                     else "coverage_plateau" if "coverage_plateau" in search.stops.values()
                                     and "max_new_states" not in search.stops.values()
                                     else "max_new_states")
    summary["elapsed_s"] = max(s["elapsed_s"] for s in local)
    summary["cross_check_wall_s"] = round(
        sum(float(s.get("cross_check_wall_s", 0.0) or 0.0) for s in local), 6
    )
    if any("determinism_preflight_wall_s" in s for s in local):
        summary["determinism_preflight_wall_s"] = round(
            sum(float(s.get("determinism_preflight_wall_s", 0.0) or 0.0) for s in local),
            6,
        )
    merged_read_set = _merge_read_set_reuse_summaries(local, states, summary)
    if merged_read_set is not None:
        summary["read_set_reuse"] = merged_read_set
    merged_snapshot_start = _merge_snapshot_start_summaries(local)
    if merged_snapshot_start is not None:
        summary["snapshot_start"] = merged_snapshot_start
    if states:
        states[0]["recovery_state_search_summary"] = summary
    if any("is_control" in r for r in states):
        states.sort(key=lambda r: r.get("fault_at", -1) != 0)
    # Ordinary runtime points and the clean control are repeated on all shards.
    rows = [r for r in first["runtime_sweep_results"] if r.get("fault_type") != "rs"]
    rows = states + copy.deepcopy(rows)
    for row in rows:
        normalize_legacy_mram_fault_evidence_row(row)
    first_sweep = first["summary"]["runtime_sweep"]
    context = first["state_search_shard"]["report_context"]
    expect = ExpectConfig(**context["expect"])
    memory = SimpleNamespace(page_size=context["page_size"],
                             slots={k: SimpleNamespace(**v) for k, v in context["slots"].items()})
    profile_ns = SimpleNamespace(
        memory=memory,
        expect=expect,
        known_findings=copy.deepcopy(context.get("known_findings") or []),
        metadata_fault_regions=[
            MetadataFaultRegion(
                name=str(region["name"]),
                start=int(region["start"]),
                end=int(region["end"]),
                parent=(
                    str(region["parent"])
                    if region.get("parent") is not None
                    else None
                ),
            )
            for region in context.get("metadata_fault_regions") or ()
            if isinstance(region, dict)
            and region.get("name") is not None
            and region.get("start") is not None
            and region.get("end") is not None
        ],
    )
    fault_sweep_fields = {
        "mram_torn_word_choices": tuple(
            tuple(item) for item in context.get("mram_torn_word_choices") or ()
        ),
        "torn_word_choices": tuple(
            tuple(item) for item in context.get("torn_word_choices") or ()
        ),
        "require_judged_points_per_mode": bool(
            context.get("require_judged_points_per_mode", False)
        ),
        "require_evaluated_points_per_kind": bool(
            context.get("require_evaluated_points_per_kind", False)
        ),
    }
    if isinstance(context.get("recovery_coverage_scope"), dict):
        fault_sweep_fields["recovery_coverage"] = SimpleNamespace(
            enabled=True,
            scope=context["recovery_coverage_scope"],
        )
    profile_ns.fault_sweep = SimpleNamespace(**fault_sweep_fields)
    sweep = summarize_runtime_sweep(
        rows, total_writes=context["total_writes"], profile=profile_ns,
        planned_fault_types=context["planned_fault_types"],
        planned_torn_word_modes=(
            list(context.get("planned_torn_word_modes") or ()) or None
        ),
        expected_fault_points=first["fault_points_tested"],
        expected_control_points=first_sweep["campaign_integrity"]["expected_control_points"],
        expected_outcome_override=expect.control_outcome,
        calibration_coverage=first_sweep.get("calibration_coverage"),
        calibration_point_coverage=context["calibration_point_coverage"],
        rc_injection_config_override=first.get("rc_injection_config"),
        not_requested_expected_points=list(
            context.get("not_requested_expected_points") or ()
        ),
        require_expected_points=bool(context.get("require_expected_points", False)),
    )
    for key in ("configured_fault_types", "allowed_images", "compatibility_field_scopes"):
        if key in first_sweep:
            sweep[key] = first_sweep[key]
    regions = compute_region_breakdown(rows, expect.control_outcome)
    if regions:
        sweep["region_breakdown"] = regions
    sweep["point_counts"]["sources"] = ["runtime_sweep"]
    corpus, corpus_error = merge_corpus_reports(reports, summary["states_booted"])
    if corpus is not None:
        summary["corpus"] = merged_search_corpus(corpus)
        if states:
            states[0]["recovery_state_search_summary"]["corpus"] = copy.deepcopy(
                summary["corpus"]
            )
    sweep["recovery_state_search"] = summary
    verdict = compute_verdict(sweep, expect)
    if (
        summary["stopped_reason"] != "complete"
        and not sweep.get("expected_points_error")
    ):
        sweep["campaign_complete"] = sweep["campaign_integrity"]["complete"] = False
        verdict = f"INCONCLUSIVE \u2014 state search stopped on {summary['stopped_reason']}"
    elif summary["stopped_reason"] != "complete":
        sweep["campaign_complete"] = sweep["campaign_integrity"]["complete"] = False
    if corpus_error:
        if sweep.get("expected_points_error"):
            verdict += " (chain corpus: {})".format(corpus_error)
        else:
            verdict = "FAIL \u2014 chain corpus " + corpus_error
    if context.get("require_complete_state_search") is True:
        verdict = apply_complete_state_search_policy(
            verdict,
            sweep,
            allow_empty_corpus=bool(context.get("allow_empty_corpus", False)),
            allow_deferred_corpus_replay=bool(
                context.get("allow_deferred_corpus_replay", False)
            ),
        )
    report = {k: first[k] for k in ("profile", "profile_path", "project_root", "schema_version", "expect", "git",
                                     "emulation", "calibrated_writes", "calibrated_erases", "fault_points_tested",
                                     "fault_points_tested_scope", "calibration", "target_source",
                                     "security_policy", "contracts") if k in first}
    from report_enums import REPORT_SCHEMA_VERSION

    ownership = ownership_plan_for_report(first["summary"].get("ownership_layout"))
    report.update({
        "engine": "renode-test",
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "runtime_sweep_results": rows,
        "summary": {"runtime_sweep": sweep, "ownership_layout": ownership},
        "verdict": qualify_ownership_verdict(verdict, ownership),
        "state_search_merge": {**inputs, "stopped_shards": search.stops},
    })
    if corpus is not None:
        report["summary"]["chain_corpus"] = corpus
    if isinstance(sweep.get("recovery_coverage"), dict):
        report["recovery_coverage"] = sweep["recovery_coverage"]
    from script_notices import merge_notices
    notices = merge_notices(*(part.get("notices") for part in reports))
    if notices["entries"] or notices["omitted_calls"]:
        report["notices"] = notices
    attach_security_aggregate(report)
    return report


def merge_files(paths, output):
    reports = []
    for path in paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"{path} is not an audit report")
        reports.append(data)
    try:
        result = merge_reports(reports)
    except (KeyError, TypeError, AttributeError, IndexError) as exc:
        raise ValueError(f"malformed state search shard report ({exc})") from exc
    output.parent.mkdir(parents=True, exist_ok=True)
    from chain_corpus import create_umask_temp_file

    descriptor, temporary_name = create_umask_temp_file(
        output.parent, prefix="." + output.name + ".", suffix=".tmp"
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    return result

# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Generation-two partitioning and the trace evidence needed for an offline merge.

This module also runs inside Renode's IronPython.
"""

import copy

from recovery_search import (
    RecoveryStateExplorer,
    RecoverySearchError,
    format_cut,
    _recovery_exclusion,
)
from chain_keys import entry_id as chain_entry_id


def state_owner(identity_hex, count):
    return int(identity_hex[:8], 16) % count


def call_context_partition_key(cuts):
    keys = [cut.get("corpus_key") for cut in cuts]
    if not keys or any(key is None for key in keys):
        raise RecoverySearchError(
            "call_context shard partition requires a call-context key for every cut"
        )
    return chain_entry_id(keys)


def partition_key_owner(key, count):
    text = str(key)
    suffix = text[len("chain-"):] if text.startswith("chain-") else ""
    if len(suffix) != 24 or any(
        character not in "0123456789abcdef" for character in suffix
    ):
        raise ValueError("invalid call-context shard partition key {!r}".format(key))
    return int(suffix[:8], 16) % count


def call_context_owner(cuts, count):
    return partition_key_owner(call_context_partition_key(cuts), count)


def chain_key(cuts):
    return tuple(cut["trace_sequence"] for cut in cuts)


class ShardedRecoveryStateExplorer(RecoveryStateExplorer):
    # Every shard must explore from the same initial state even though only
    # one shard performs corpus replay.
    _reuse_corpus_states = False

    def __init__(self, *args, **kwargs):
        self.shard_count = kwargs.pop("shard_count")
        self.shard_index = kwargs.pop("shard_index")
        self.shard_partition = str(
            kwargs.pop("shard_partition", "state_identity") or "state_identity"
        )
        if self.shard_partition not in ("state_identity", "call_context"):
            raise RecoverySearchError(
                "unsupported shard partition {!r}".format(self.shard_partition)
            )
        super(ShardedRecoveryStateExplorer, self).__init__(*args, **kwargs)
        if (
            self.shard_partition == "call_context"
            and self.order in ("coverage_guided", "best_first")
        ):
            raise RecoverySearchError(
                "call_context shard partition requires breadth_first or "
                "write_site order; dynamic orders can assign a collapsed state "
                "from different generation-two chains on different shards"
            )
        self._evidence = {"roots": [], "expansions": {}, "cross_checks": []}
        self._preview_evidence = None
        self._second_seen = set()
        self._foreign = set()
        self._partition_key_by_identity = {}
        self._preview_partition_key_by_identity = {}
        # write_site first boots every distinct first-cut state on every
        # runner.  Those common traces are then ranked to completion before
        # any owned child is booted.  Consequently every runner computes the
        # same generation-two order even when runners execute at different
        # times.  Newly ranked identities are assigned round-robin; all later
        # cuts reaching one identity keep its first owner.
        self._write_site_phase = "roots" if self.order == "write_site" else None
        self._write_site_partition_rank = 0
        self._write_site_owner_by_identity = {}
        self._write_site_partition_seen = set()
        self._write_site_deferred = []
        self._write_site_owned_records = []

    def _call_context_partition(self, identity, chain, preview=False):
        by_identity = (
            self._preview_partition_key_by_identity
            if preview
            else self._partition_key_by_identity
        )
        key = by_identity.get(identity)
        if key is None:
            key = call_context_partition_key(chain)
            by_identity[identity] = key
        return key, partition_key_owner(key, self.shard_count)

    @staticmethod
    def _annotate_partition(cut, key, owner):
        cut["shard_partition_key"] = key
        cut["shard_partition_owner"] = owner

    def _write_site_root_expand(self, frames, selected, counts, preview):
        """Expand only the common calibration frame during the root phase."""
        root_position = None
        for position, frame in enumerate(frames):
            if frame[0] is None:
                root_position = position
                break
        if root_position is None:
            if preview:
                return RecoveryStateExplorer._expand(
                    self, frames, selected, counts, preview=True
                )
            self._write_site_phase = "partition"
            self._write_site_partition_seen = set(self._seen) | set(self._read_set_seen)
            return RecoveryStateExplorer._expand_write_site(
                self, frames, selected, counts, preview=False
            )

        root_frames = type(frames)([frames[root_position]])
        del frames[root_position]
        visit = RecoveryStateExplorer._expand_write_site(
            self, root_frames, selected, counts, preview=preview
        )
        if root_frames:
            frames.appendleft(root_frames[0])
        return visit

    def _finish_write_site_partition(self):
        """Make this runner's ranked slice the next pending work."""
        self._write_site_phase = "local"
        for parent, index in self._write_site_deferred:
            state = self._computed_frontier.pop((parent, index))
            self._pending.append((parent, index, state))
        self._write_site_deferred = []

    def _write_site_partition_edge(
        self, parent, index, state, cut, expansion, counts, preview
    ):
        """Record one common ranked edge and defer owned visits until ranked."""
        if preview:
            # A stop during the root phase has not yet established the common
            # partition.  The projected candidate still contributes to the
            # lower-bound counters, but is not durable merge evidence.
            return None

        identity = state.identity_hex()
        rank = self._write_site_partition_rank
        self._write_site_partition_rank += 1
        if self.shard_partition == "call_context":
            _operations, prefix = self._source(parent)
            partition_key, owner = self._call_context_partition(
                identity, prefix + (cut,)
            )
            self._annotate_partition(cut, partition_key, owner)
            self._write_site_owner_by_identity.setdefault(identity, owner)
        else:
            owner = self._write_site_owner_by_identity.get(identity)
            if owner is None:
                owner = len(self._write_site_owner_by_identity) % self.shard_count
                self._write_site_owner_by_identity[identity] = owner
        cut["write_site_partition_rank"] = rank
        cut["write_site_partition_owner"] = owner
        edge = [cut, identity]

        if identity not in self._second_seen:
            self._second_seen.add(identity)
        self._write_site_partition_seen.add(identity)

        if owner != self.shard_index:
            self._foreign.add(identity)
            expansion.setdefault("peer_edges", []).append(edge)
            counts["recovery_operations_considered"] -= 1
            counts["states_computed"] -= 1
            return None

        expansion["edges"].append(edge)
        key = (parent, index)
        self._computed_frontier[key] = state
        self._write_site_deferred.append(key)
        if self.plan_only:
            self._write_site_owned_records.append(
                (rank, parent, index, identity)
            )
        return None

    def _site_register(self, parent, base_state, selected, counts):
        registered = super(ShardedRecoveryStateExplorer, self)._site_register(
            parent, base_state, selected, counts
        )
        if parent is not None:
            expansion = self._evidence["expansions"].setdefault(str(parent), {
                "edges": [],
                "excluded_by_fault_type": 0,
                "excluded_by_address": 0,
            })
            by_type = 0
            by_address = 0
            for operation in self._parent_trace(parent):
                exclusion = _recovery_exclusion(
                    operation,
                    self.recovery_operation_kinds,
                    self.flash_base,
                    self.address_ranges,
                )
                if exclusion == "recovery_operations_excluded_by_fault_type":
                    by_type += 1
                elif exclusion == "recovery_operations_excluded_by_address":
                    by_address += 1
            expansion["excluded_by_fault_type"] = by_type
            expansion["excluded_by_address"] = by_address
        return registered

    def _expand(self, frames, selected, counts, preview=False):
        parent, index = frames[0][:2]
        phase = self._write_site_phase
        if self.order == "write_site" and phase == "roots":
            visit = self._write_site_root_expand(
                frames, selected, counts, preview
            )
        elif (
            self.order == "write_site"
            and phase == "partition"
            and self.plan_only
        ):
            visit = RecoveryStateExplorer._expand_write_site(
                self, frames, selected, counts, preview=preview
            )
        else:
            visit = super(ShardedRecoveryStateExplorer, self)._expand(
                frames, selected, counts, preview
            )
        if getattr(self, "_last_expanded_index", None) is not None:
            parent = self._last_expanded_parent
            index = self._last_expanded_index
        elif self.order == "best_first" and not self.plan_only:
            return None
        # The budget preview belongs to this report. Resume starts at the
        # durable cursor and records these edges once as it actually reaches them.
        if preview and self._preview_evidence is None:
            self._preview_evidence = {"roots": [], "expansions": {}}
            # Main exploration may already have assigned a collapsed state to
            # the first call-context chain that reached it.  Frontier projection
            # must inherit those durable choices instead of starting from the
            # pre-run snapshot and assigning the same state from a later chain.
            self._preview_partition_key_by_identity = dict(
                self._partition_key_by_identity
            )
        evidence = self._preview_evidence if preview else self._evidence
        if parent is None:
            if visit:
                cut = format_cut(self.calibration_operations[index], self.flash_base)
                if self.order == "best_first":
                    cut["tier_key"] = list(self._cut_tier_key(None, index))
                    cut["region_tier"] = self._cut_region_tier(None, index)
                evidence["roots"].append([cut, visit[2].identity_hex()])
            return visit

        generation = self._parent_meta(parent)["generation"]
        if generation == self.max_cuts:
            return None
        if preview and self.order == "write_site" and phase == "roots":
            return visit
        op = self._parent_trace(parent)[index]
        expansion = evidence["expansions"].setdefault(str(parent), {
            "edges": [], "excluded_by_fault_type": 0, "excluded_by_address": 0,
        })
        if getattr(self, "_last_expand_batched", False):
            for exclusion, count in self._last_skipped_exclusions.items():
                expansion[exclusion[len("recovery_operations_"):]] += int(count)
            if not visit:
                return None
        if not visit:
            exclusion = _recovery_exclusion(op, self.recovery_operation_kinds,
                                            self.flash_base, self.address_ranges)
            expansion[exclusion[len("recovery_operations_"):]] += 1
            return None
        identity = visit[2].identity_hex()
        cut = format_cut(op, self.flash_base)
        if self.order == "best_first":
            cut["tier_key"] = list(self._cut_tier_key(parent, index))
            cut["region_tier"] = self._cut_region_tier(parent, index)
        edge = [cut, identity]
        if generation == 1:
            if self.order == "write_site" and self._write_site_phase == "partition":
                result = self._write_site_partition_edge(
                    parent, index, visit[2], cut, expansion, counts, preview
                )
                if not preview and not frames:
                    self._finish_write_site_partition()
                return result
            if not preview:
                self._second_seen.add(identity)
            if self.shard_partition == "call_context":
                _operations, prefix = self._source(parent)
                partition_key, owner = self._call_context_partition(
                    identity, prefix + (cut,), preview=preview
                )
                self._annotate_partition(cut, partition_key, owner)
            else:
                owner = state_owner(identity, self.shard_count)
            if owner != self.shard_index:
                if not preview:
                    self._foreign.add(identity)
                expansion.setdefault("peer_edges", []).append(edge)
                counts["recovery_operations_considered"] -= 1
                counts["states_computed"] -= 1
                return None
        expansion["edges"].append(edge)
        return visit

    def _boot(self, state, chain, generation, operation=None, cross_check_ordinal=None):
        if generation == 2:
            cross_check_ordinal = len(self._second_seen)
        result = super(ShardedRecoveryStateExplorer, self)._boot(
            state, chain, generation, operation, cross_check_ordinal
        )
        if generation == 1:
            self._second_seen.add(state.identity_hex())
        return result

    def _needs_boot(self, parent, state):
        if parent is None:
            return super(ShardedRecoveryStateExplorer, self)._needs_boot(parent, state)
        if self.order == "write_site" and self._write_site_phase == "partition":
            return state.identity_hex() not in self._write_site_partition_seen
        return (state.identity_hex() not in self._foreign and
                super(ShardedRecoveryStateExplorer, self)._needs_boot(parent, state))

    def _prefetch_owns_candidate(self, parent, candidate_state, chain, generation):
        if parent is None:
            return True
        identity = candidate_state.identity_hex()
        if identity in self._foreign:
            return False
        if self.order == "write_site":
            if self._write_site_phase in ("roots", "partition"):
                return False
            owner = self._write_site_owner_by_identity.get(identity)
            return owner is None or owner == self.shard_index
        if generation == 2:
            if self.shard_partition == "call_context":
                _key, owner = self._call_context_partition(
                    identity, chain, preview=True
                )
            else:
                owner = state_owner(identity, self.shard_count)
            return owner == self.shard_index
        return True

    def _visit(self, parent, index, state):
        if (
            parent is not None
            and state.identity_hex() in self._foreign
            and state.identity_hex() not in self._seen
            and state.identity_hex() not in self._read_set_seen
        ):
            operations, prefix = self._source(parent)
            operation = operations[index]
            chain = prefix + (format_cut(operation, self.flash_base),)
            check = self._maybe_cross_check(state, chain, len(chain), operation)
            self._count_reuse(self.summary, chain)
            if check is not None:
                self._evidence["cross_checks"].append([chain_key(chain), check])
            return
        if (
            self.order == "best_first"
            and parent is not None
            and (
                state.identity_hex() in self._seen
                or state.identity_hex() in self._read_set_seen
            )
        ):
            operations, prefix = self._source(parent)
            operation = operations[index]
            chain = prefix + (format_cut(operation, self.flash_base),)
            if len(chain) == 2 and self.cross_check_every > 0:
                check = self._maybe_cross_check(state, chain, 2, operation)
                if check is not None:
                    self._evidence["cross_checks"].append([chain_key(chain), check])
        result = super(ShardedRecoveryStateExplorer, self)._visit(parent, index, state)
        if parent is None:
            self._second_seen.add(state.identity_hex())
        return result

    def _maybe_cross_check(self, state, chain, generation, operation, selection_ordinal=None):
        # The merged replay can interleave roots and children differently from
        # a shard's common-roots phase.  Preserve proof for every write_site
        # generation-two selection, and for every deeper selection in all
        # orders, so the merger can apply the global cross-check ordinal.
        if (
            generation > 2
            or (self.order in ("best_first", "write_site") and generation >= 2)
        ) and self.cross_check_every > 0:
            selection_ordinal = self.cross_check_every
        return super(ShardedRecoveryStateExplorer, self)._maybe_cross_check(
            state, chain, generation, operation, selection_ordinal
        )

    def _plan_generation_two(self, rows, selected):
        if self.order != "write_site":
            return super(ShardedRecoveryStateExplorer, self)._plan_generation_two(
                rows, selected
            )

        # The ordinary write_site planner deliberately sizes traces in
        # calibration order.  A shard additionally needs the common ranked
        # ownership pass so its prediction matches the slice it will run.
        while self._frames:
            self._check_plan_time()
            self._expand(self._frames, selected, self.summary)
        self._check_plan_time()

        parents = [
            index
            for index, result in enumerate(self.results)
            if not result.get("corpus_replay_step")
            and result["recovery_state_search"]["generation"] == 1
        ]
        by_parent = dict((parent, position) for position, parent in enumerate(parents))
        candidate_count = [0] * len(rows)
        identities_by_parent = [set() for _ in rows]
        new_count = [0] * len(rows)
        seen = set(self._seen)
        new_identities = set()
        owned_identities = set()
        for _rank, parent, _index, identity in sorted(
            self._write_site_owned_records
        ):
            position = by_parent[parent]
            candidate_count[position] += 1
            identities_by_parent[position].add(identity)
            owned_identities.add(identity)
            if identity not in seen and identity not in new_identities:
                new_identities.add(identity)
                new_count[position] += 1

        for position, row in enumerate(rows):
            reused = candidate_count[position] - new_count[position]
            row.update({
                "distinct_candidate_states": len(identities_by_parent[position]),
                "new_states": new_count[position],
                "reused_candidates": reused,
                "recovery_boots_through_generation_two": 1 + new_count[position],
                "measured_boot_s": self._boot_times[position],
            })
            self.summary["states_reused"] += reused
            self.summary["states_reused_exact"] = (
                int(self.summary.get("states_reused_exact", 0)) + reused
            )
            kind = "erase" if row["first_cut"]["operation"] == "erase" else "program"
            self.summary[kind + "_first_states_reused"] += reused

        candidates = sum(candidate_count)
        measured = sum(self._boot_times)
        boots = len(rows) + len(new_identities)
        plan = {
            "trace_operations": self.summary["recovery_operations_seen"],
            "generation_two_candidates": candidates,
            "distinct_candidate_states": len(owned_identities),
            "new_states": len(new_identities),
            "reused_candidates": candidates - len(new_identities),
            "recovery_boots_through_generation_two": boots,
            "measured_first_cut_boot_s": measured,
            "estimated_recovery_boot_time_s": (
                round(measured / len(rows) * boots, 3) if rows else None
            ),
        }
        if self.max_cuts > 2:
            plan["deeper_counts"] = "not_estimated"
        return plan

    def checkpoint(self, inputs, elapsed_s=None, compact_traces=False, snapshot_writer=None):
        data = super(ShardedRecoveryStateExplorer, self).checkpoint(
            inputs, elapsed_s, compact_traces=compact_traces, snapshot_writer=snapshot_writer
        )
        if data is not None:
            data["shard"] = {
                "shard_index": self.shard_index, "shard_count": self.shard_count,
                "shard_partition": self.shard_partition,
                "evidence": self._evidence,
                "second_seen": sorted(self._second_seen), "foreign": sorted(self._foreign),
                "partition_keys": sorted(self._partition_key_by_identity.items()),
            }
            if self.order == "write_site":
                data["shard"]["write_site_partition"] = {
                    "phase": self._write_site_phase,
                    "rank": self._write_site_partition_rank,
                    "owners": sorted(self._write_site_owner_by_identity.items()),
                    "seen": sorted(self._write_site_partition_seen),
                    "deferred": [list(key) for key in self._write_site_deferred],
                }
        return data

    def restore(self, checkpoint, inputs):
        saved_partition = (checkpoint.get("shard") or {}).get(
            "shard_partition", "state_identity"
        )
        if saved_partition != self.shard_partition:
            raise RecoverySearchError(
                "state search checkpoint mismatch: shard_partition"
            )
        super(ShardedRecoveryStateExplorer, self).restore(checkpoint, inputs)
        shard = checkpoint["shard"]
        self._evidence = shard["evidence"]
        self._second_seen = set(shard["second_seen"])
        self._foreign = set(shard["foreign"])
        self._partition_key_by_identity = dict(
            (str(identity), str(key))
            for identity, key in (shard.get("partition_keys") or ())
        )
        if self.order == "write_site":
            state = shard.get("write_site_partition") or {}
            self._write_site_phase = str(state.get("phase") or "roots")
            self._write_site_partition_rank = int(state.get("rank", 0))
            self._write_site_owner_by_identity = dict(
                (str(identity), int(owner))
                for identity, owner in (state.get("owners") or ())
            )
            self._write_site_partition_seen = set(state.get("seen") or ())
            self._write_site_deferred = [
                (int(parent), int(index))
                for parent, index in (state.get("deferred") or ())
            ]

    def _reported_expansion(self, index):
        empty = {"edges": [], "excluded_by_address": 0, "excluded_by_fault_type": 0}
        actual = self._evidence["expansions"].get(str(index), empty)
        projected = (self._preview_evidence or {}).get("expansions", {}).get(str(index))
        if projected is None:
            return actual
        reported = {
            "edges": actual["edges"] + projected["edges"],
            "excluded_by_address": actual["excluded_by_address"] + projected["excluded_by_address"],
            "excluded_by_fault_type": actual["excluded_by_fault_type"] + projected["excluded_by_fault_type"],
        }
        if "peer_edges" in actual or "peer_edges" in projected:
            reported["peer_edges"] = actual.get("peer_edges", []) + projected.get("peer_edges", [])
        return reported

    def run(self, on_progress=None, preflight_exhausted=False):
        self._preview_evidence = None
        self._preview_partition_key_by_identity = dict(
            self._partition_key_by_identity
        )
        results, summary = super(ShardedRecoveryStateExplorer, self).run(
            on_progress, preflight_exhausted
        )
        results = [dict(row) for row in results]
        for index, row in enumerate(results):
            if row.get("corpus_replay_step"):
                continue
            if row["recovery_state_search"]["generation"] == self.max_cuts:
                row["shard_depth_excluded"] = self._eligible_count(self._traces[index])
            else:
                row["shard_expansion"] = self._reported_expansion(index)
        gen1_rows = [
            row
            for row in results
            if row["recovery_state_search"]["generation"] == 1
            and not row.get("corpus_replay_step")
        ]
        for row, trace in zip(gen1_rows, summary["first_cut_traces"]):
            expansion = row["shard_expansion"]
            owned = len(expansion["edges"])
            if owned + len(expansion.get("peer_edges", ())) == trace["generation_two_candidates"]:
                trace["owned_generation_two_candidates"] = owned
        read_set_expansions = []
        for vid, vmeta in sorted(self._read_set_virtual_parents.items()):
            v_gen = int(vmeta["generation"])
            donor_idx = int(vmeta["donor_index"])
            donor_id = str(
                self.results[donor_idx]["recovery_state_search"]["state_identity"]
            )
            v_entry = {
                "state_identity": str(vmeta["state_identity"]),
                "donor_state_identity": donor_id,
                "generation": v_gen,
                "chain": copy.deepcopy(vmeta["chain"]),
            }
            if v_gen == self.max_cuts:
                v_entry["shard_depth_excluded"] = self._eligible_count(
                    self._parent_trace(vid)
                )
            else:
                v_entry["shard_expansion"] = self._reported_expansion(vid)
            read_set_expansions.append(v_entry)
        self.partition = {
            "shard_index": self.shard_index, "shard_count": self.shard_count,
            "shard_partition": self.shard_partition,
            "max_cuts": self.max_cuts, "max_new_states": self.budget.max_new_states,
            "cross_check_every": 0 if self.cross_check is None else self.cross_check_every,
            "roots": self._evidence["roots"] + (self._preview_evidence or {}).get("roots", []),
            "cross_checks": self._evidence["cross_checks"],
        }
        if read_set_expansions:
            self.partition["read_set_expansions"] = read_set_expansions
        return results, summary

# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""SARIF 2.1.0 serialization of distinct runtime audit findings."""

from __future__ import annotations

from collections import defaultdict
from itertools import chain

from flash_wear import run_wear_evidence
from report_points import reproduction
from source_locations import SourceLocations
from trigger_discovery import selected_trigger_record

SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"


def _append_unique(items, text):
    value = str(text or "").strip()
    if value and value not in items:
        items.append(value)


def _sarif_execution_diagnostics(run, observed_points):
    """Separate campaign execution errors from non-fatal coverage diagnostics.

    SARIF ``invocations[0].executionSuccessful`` reflects whether the audit tool
    and runner executed the campaign cleanly (no runner/infrastructure errors,
    no missing results, and no setup/control abort). Non-fatal inconclusive
    coverage notes from ``security_aggregate.inconclusive_reasons`` (for
    example whole-device ownership not assessed or geometry preflight
    unavailable) are emitted as ``note`` notifications without marking the tool
    execution failed.
    """
    execution_errors = []
    coverage_notes = []

    top_error = run.data.get("error")
    if isinstance(top_error, dict):
        _append_unique(execution_errors, top_error.get("message") or str(top_error))
    elif top_error:
        _append_unique(execution_errors, top_error)

    for point in observed_points:
        if point.status == "error":
            _append_unique(
                execution_errors,
                f"{point.name}: {point.message}" if point.message else point.name,
            )

    counts = run.counts if isinstance(run.counts, dict) else {}
    totals = counts.get("totals") if isinstance(counts.get("totals"), dict) else {}
    missing_total = int(totals.get("missing", 0) or 0)
    if missing_total > 0:
        _append_unique(
            execution_errors,
            f"campaign missing {missing_total} result(s)",
        )

    summary = run.data.get("summary") or {}
    if isinstance(summary, dict):
        sections = [
            (name, section)
            for name in (
                "runtime_sweep",
                "multi_fault_runtime_sweep",
                "terminal_error_campaign",
                "combined",
                "partial_staging",
            )
            if isinstance(section := summary.get(name), dict)
        ]
        if not sections:
            sections = [("summary", summary)]
        for section_name, section in sections:
            for key in (
                "infrastructure_error_points",
                "control_infrastructure_error_points",
                "runner_error_points",
                "protocol_error_points",
                "infrastructure_error",
            ):
                count = int(section.get(key, 0) or 0)
                if count > 0:
                    _append_unique(
                        execution_errors,
                        f"{section_name} recorded {count} {key.replace('_', ' ')}",
                    )
            missing_points = int(section.get("missing_result_points", 0) or 0)
            if missing_points > 0:
                _append_unique(
                    execution_errors,
                    f"{section_name} missing {missing_points} result point(s)",
                )

    verdict = str(run.data.get("verdict", "") or "").strip()
    if verdict.startswith("ERROR"):
        _append_unique(execution_errors, verdict)
    elif verdict.startswith("INCONCLUSIVE") and not observed_points and not run.data.get("security_aggregate"):
        _append_unique(execution_errors, verdict)

    aggregate = run.data.get("security_aggregate") or {}
    if isinstance(aggregate, dict):
        for reason in aggregate.get("inconclusive_reasons") or ():
            _append_unique(coverage_notes, reason)

    return execution_errors, coverage_notes


def sarif_run(run, root):
    sources = {}
    groups = defaultdict(list)
    observed_points = list(run.points())
    for point in chain(observed_points, run.additional_findings()):
        if not point.findings:
            continue
        elf = point.elf or run.elf
        if elf not in sources:
            sources[elf] = SourceLocations(elf, root, input_entries=run.input_entries)
        source = sources[elf]
        location = source.lookup(point.row)
        if not location:
            location = (source.uri(run.profile_path), 1)
        seen = set()
        for finding in point.findings:
            key = (finding.rule, finding.subject, location, point.component or "")
            if key not in seen:
                groups[key].append((point, finding))
                seen.add(key)
    rule_ids = sorted({key[0] for key in groups})
    rules = [{"id": rule, "shortDescription": {"text": rule.replace("_", " ")}} for rule in rule_ids]
    results = []
    for (rule, _, (uri, line), component), entries in sorted(groups.items()):
        message = entries[0][1].message
        points = []
        explanations = {}
        for point, _ in entries:
            row = point.row if isinstance(point.row, dict) else {}
            record = {
                "name": point.name,
                "kind": point.kind,
                "reproduction": point.selector or reproduction(row),
            }
            if "fault_at" in row and not row.get("is_control") and row.get("fault_type") != "control":
                record["fault_at"] = row.get("fault_at")
                raw_op = str(row.get("operation_kind") or "").strip().lower()
                ft = row.get("fault_type") or ("e" if raw_op == "erase" else "w")
                record["fault_type"] = ft
                ft_base = str(ft).split(":", 1)[0].strip().lower()
                record["operation_kind"] = row.get("operation_kind") or (
                    "erase"
                    if ft_base in ("e", "a", "interrupted_erase", "multi_sector_atomicity")
                    else "program"
                )
            if isinstance(row.get("mram_fault_evidence"), dict):
                record["mram_fault_evidence"] = row["mram_fault_evidence"]
            if isinstance(row.get("marginal_operations"), dict):
                record["marginal_operations"] = row["marginal_operations"]
            if isinstance(row.get("fault_snapshot"), dict):
                record["fault_snapshot"] = row["fault_snapshot"]
            explanation = row.get("failure_explanation")
            if explanation:
                record["failure_explanation"] = explanation
                explanations[explanation["message"]] = None
            points.append(record)
        if explanations:
            message += "\n" + "\n".join(explanations)
        properties = {"profile": run.name, "points": points}
        if component:
            properties["component"] = component
        results.append({
            "ruleId": rule, "level": "error",
            "message": {"text": f"{message} ({len(points)} affected point(s))"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}],
            "properties": properties,
        })
    execution_errors, coverage_notes = _sarif_execution_diagnostics(run, observed_points)
    invocation = {"executionSuccessful": not execution_errors}
    notifications = [
        {"level": "error", "message": {"text": reason}}
        for reason in execution_errors
    ]
    seen_texts = set(execution_errors)
    for note in coverage_notes:
        if note not in seen_texts:
            notifications.append({"level": "note", "message": {"text": note}})
            seen_texts.add(note)
    if notifications:
        invocation["toolExecutionNotifications"] = notifications
    report = {"tool": {"driver": {"name": "Tardigrade", "rules": rules}},
              "automationDetails": {"id": f"{run.name}/"}, "invocations": [invocation], "results": results}
    first_cuts = run.counts.get("first_cut_states") or {}
    summary = run.data.get("summary") or {}
    sweep = summary.get("runtime_sweep") if isinstance(summary.get("runtime_sweep"), dict) else summary
    run_props = {}
    wear = run_wear_evidence(run.data)
    if wear is not None:
        run_props["flash_wear"] = wear
    if first_cuts.get("available"):
        run_props["first_cut_states"] = first_cuts
    if isinstance(sweep, dict) and sweep.get("fault_evidence"):
        run_props["fault_evidence"] = sweep["fault_evidence"]
    update_trigger = selected_trigger_record(run.data.get("trigger_discovery"))
    if update_trigger is not None:
        run_props["update_trigger"] = update_trigger
    if coverage_notes:
        run_props["inconclusive_reasons"] = list(coverage_notes)
    if run_props:
        report["properties"] = run_props
    return report


def sarif_report(runs, root):
    return {"version": "2.1.0", "$schema": SARIF_SCHEMA, "runs": [sarif_run(run, root) for run in runs]}

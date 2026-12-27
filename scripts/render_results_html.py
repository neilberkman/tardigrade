#!/usr/bin/env python3
"""Render HTML summaries for audit/self-test JSON outputs."""

from __future__ import annotations

import argparse
import html
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from boot_outcomes import PREVIOUS_IMAGE_EXPLANATION
from clause_evidence import clause_evidence, clause_html
from point_counts import point_count_rows
from report_points import CAMPAIGNS, ReportRun, point_label, point_status

from fault_classification import _effective_boot_result, result_has_issues
from audit_report import ownership_assessment, summarize_runtime_sweep


FAULT_LABELS = {
    "w": "power_loss",
    "b": "bit_corruption",
    "s": "silent_write_failure",
    "g": "driver_error",
    "x": "rc_injection",
    "d": "write_disturb",
    "l": "wear_leveling_corruption",
    "e": "interrupted_erase",
    "a": "multi_sector_atomicity",
}


def render_ownership_layout_panel(
    payload: Dict[str, Any], *, anchor_id: str = "ownership-layout-panel"
) -> str:
    """Render whole-device byte-ownership assessment state."""
    plan = (payload.get("summary") or {}).get("ownership_layout")
    if not isinstance(plan, dict):
        return ""
    assessed, reason = ownership_assessment(plan)
    regions = plan.get("regions") or []
    bounds = plan.get("bounds") or []
    component_plans = plan.get("components") or {}
    component_text = ""
    if isinstance(component_plans, dict) and component_plans:
        states = []
        for name in sorted(component_plans):
            component_ok, _component_reason = ownership_assessment(
                component_plans[name]
            )
            states.append("{}={}".format(
                name, "assessed" if component_ok else "not assessed"
            ))
        component_text = " &nbsp; <span>components</span> {}".format(
            html.escape(", ".join(states))
        )
    status = "assessed" if assessed else "NOT ASSESSED"
    detail = "complete manifest" if assessed else (reason or "completeness not asserted")
    return (
        "<div id='{}' class='telemetry-heading'><span>durable-memory ownership</span>"
        "<code>{}</code></div>"
        "<p class='path'><span>status</span> {} &nbsp; "
        "<span>owners</span> {} &nbsp; <span>bounds</span> {}{} &nbsp; "
        "<span>detail</span> {}</p>"
    ).format(
        html.escape(anchor_id, quote=True),
        html.escape(status),
        html.escape(status),
        len(regions),
        len(bounds),
        component_text,
        html.escape(str(detail)),
    )


def _render_verdict_html(verdict: str, ownership_anchor: Optional[str] = None) -> str:
    """Render verdict text, linking the ownership qualification when its panel is present."""
    escaped = html.escape(verdict)
    phrase = "whole-device layout not assessed"
    if ownership_anchor and phrase in verdict:
        link = (
            "<a href='#{}' title='See durable-memory ownership panel below; "
            "set ownership_manifest_complete: true to assert whole-device coverage'>{}</a>"
        ).format(html.escape(ownership_anchor, quote=True), phrase)
        return escaped.replace(phrase, link, 1)
    return escaped


def render_security_erase_panel(payload: Dict[str, Any]) -> str:
    """Render static erase-domain findings and selected cutpoint count."""
    summary = payload.get("summary", {})
    layout = summary.get("persistent_state_layout")
    if not isinstance(layout, dict) or layout.get("status") != "analyzed":
        return ""
    findings = layout.get("findings") or []
    selector = summary.get("security_state_erase") or {}
    count = len(selector.get("cutpoints") or []) if isinstance(selector, dict) else 0
    if not findings and not count:
        return ""
    rows = []
    for finding in findings:
        unit = finding.get("unit") or {}
        fields = ", ".join(str(item.get("name", "")) for item in finding.get("fields", []))
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                html.escape(str(finding.get("code", ""))),
                html.escape("[0x{:X}, 0x{:X})".format(_as_int(unit.get("start")), _as_int(unit.get("end")))),
                html.escape(fields),
            )
        )
    if not rows:
        rows.append("<tr><td colspan='3'>No shared security erase units.</td></tr>")
    return (
        "<div class='telemetry-heading'><span>security erase domains</span>"
        "<code>{} semantic cuts</code></div>"
        "<table class='telemetry-table'><thead><tr><th>finding</th><th>unit</th><th>resident fields</th></tr></thead>"
        "<tbody>{}</tbody></table>".format(count, "".join(rows))
    )


def render_boundary_campaign_panel(payload: Dict[str, Any]) -> str:
    """Render logical counter campaign classifications and rollback checks."""
    reports = payload.get("boundary_campaign_results") or []
    if not isinstance(reports, list) or not reports:
        return ""
    rows = []
    detail_rows = []
    for report in reports:
        summary = report.get("summary") or {}
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                html.escape(str(report.get("campaign", ""))),
                _as_int(report.get("logical_capacity")),
                _as_int(summary.get("candidate_rejected_before_persistence")),
                _as_int(summary.get("candidate_accepted_and_correctly_persisted")),
                _as_int(summary.get("candidate_accepted_but_persisted_state_is_smaller")),
                _as_int(summary.get("follow_up_rollback_accepted")),
                _as_int(summary.get("infrastructure_setup_failure")),
                html.escape(str(report.get("verdict", "INCONCLUSIVE"))),
            )
        )
        for result in report.get("results") or []:
            if not isinstance(result, dict):
                continue
            snapshot_evidence = result.get("boundary_snapshot_restore") or result.get("boundary_snapshot_capture")
            if not isinstance(snapshot_evidence, dict):
                snapshot_evidence = {}
            component_details = []
            for component in snapshot_evidence.get("components") or []:
                if isinstance(component, dict):
                    component_details.append(
                        "{} ({} bytes, sha256={})".format(
                            component.get("name", "?"),
                            component.get("length", "?"),
                            component.get("sha256", "?"),
                        )
                    )
                else:
                    component_details.append(str(component))
            detail_rows.append(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                    html.escape(str(report.get("campaign", ""))),
                    _as_int(result.get("resolved_value")),
                    html.escape(str(result.get("classification", "infrastructure/setup failure"))),
                    html.escape(str(result.get("follow_up_classification", "—"))),
                    html.escape(str(result.get("persisted_value", "—"))),
                    html.escape(str(snapshot_evidence.get("path", "—"))),
                    html.escape(str(snapshot_evidence.get("backend_identity", "—"))),
                    html.escape(str(snapshot_evidence.get("sha256", "—"))),
                    html.escape("; ".join(component_details) if component_details else "—"),
                    html.escape(str(result.get("infrastructure_reason", "—"))),
                )
            )
    return (
        "<div class='telemetry-heading'><span>security counter boundaries</span>"
        "<code>candidate / follow-up relation</code></div>"
        "<table class='telemetry-table'><thead><tr>"
        "<th>campaign</th><th>capacity</th><th>rejected</th><th>persisted</th>"
        "<th>smaller state</th><th>rollback accepted</th><th>infrastructure</th><th>verdict</th>"
        "</tr></thead><tbody>{}</tbody></table>".format("".join(rows))
        + ("<h4>per-value evidence</h4><table class='telemetry-table'><thead><tr>"
           "<th>campaign</th><th>value</th><th>candidate</th><th>follow-up</th><th>persisted</th><th>snapshot path</th><th>backend identity</th><th>snapshot digest</th><th>components (length/digest)</th><th>reason</th>"
           "</tr></thead><tbody>{}</tbody></table>".format("".join(detail_rows)) if detail_rows else "")
    )


def render_authorization_review_panel(payload: Dict[str, Any]) -> str:
    """Render the fail-closed reviewed-versus-signed authorization report."""
    report = payload.get("authorization_review_analysis")
    if not isinstance(report, dict):
        return ""
    findings = report.get("findings") or []
    rows = []
    for finding in findings[:256]:
        evidence = finding.get("evidence") or {}
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                html.escape(str(finding.get("id", ""))),
                html.escape(str(finding.get("sequence", ""))),
                html.escape(str(evidence.get("field", evidence.get("event", "—")))),
                html.escape(str(finding.get("message", ""))),
            )
        )
    if not rows:
        rows.append("<tr><td colspan='4'>No authorization-review findings.</td></tr>")
    return (
        "<div class='telemetry-heading'><span>authorization review</span>"
        "<code>{} variants / {} traces / {}</code></div>"
        "<table class='telemetry-table'><thead><tr>"
        "<th>finding</th><th>sequence</th><th>field/event</th><th>message</th>"
        "</tr></thead><tbody>{}</tbody></table>"
    ).format(
        _as_int(report.get("variants_analyzed")),
        _as_int(report.get("traces_analyzed")),
        html.escape(str(report.get("verdict", "INCONCLUSIVE"))),
        "".join(rows),
    )


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def classify_payload(payload: Any) -> str:
    if isinstance(payload, list) and all(isinstance(row, dict) and "boot_outcome" in row for row in payload):
        return "runtime"
    if isinstance(payload, dict) and "aborted" in payload and isinstance(payload.get("results"), list):
        return "runtime"
    if isinstance(payload, dict) and "boot_outcome" in payload:
        return "runtime"
    if isinstance(payload, dict) and ("runtime_sweep_results" in payload or ("engine" in payload and "summary" in payload)):
        return "audit"
    if isinstance(payload, dict) and "total_profiles" in payload and "results" in payload:
        return "self_test"
    if isinstance(payload, dict) and "clusters" in payload and "totals" in payload:
        return "matrix"
    return "unknown"


def status_class(value: Any) -> str:
    """Map report values to a fixed CSS vocabulary."""
    normalized = str(value or "unknown").strip().lower()
    if normalized.startswith("pass") or normalized in {"success", "ok", "clean"}:
        return "status-pass"
    if normalized.startswith("fail") or normalized in {
        "error",
        "hard_fault",
        "memory_checks_unmet",
        "no_boot",
        "previous_image",
        "wrong_image",
    }:
        return "status-fail"
    return "status-warn"


def _boot_span_outcomes(result: Dict[str, Any]) -> Tuple[str, str]:
    initial = str(
        result.get("initial_boot_outcome") or result.get("boot_outcome") or "unknown"
    )
    final = result.get("final_boot_outcome")
    if final is None:
        final = result.get("effective_outcome")
    if final is None:
        final, _ = _effective_boot_result(result)
    return initial, str(final or initial or "unknown")


def render_fault_grid(results: List[Dict[str, Any]], expected_outcome: str = "success") -> str:
    points = [r for r in results if not r.get("is_control", False)]
    if not points:
        return "<p class='empty-state'>No runtime sweep results found.</p>"

    points.sort(
        key=lambda r: (
            str(
                r.get("fault_type")
                or ("e" if str(r.get("operation_kind") or "").strip().lower() == "erase" else "w")
            ),
            int(r.get("fault_requested", r.get("fault_at", 0))),
        )
    )

    cells = []
    explanations = []
    for p in points:
        raw_op = str(p.get("operation_kind") or "").strip().lower()
        ftype = str(p.get("fault_type") or ("e" if raw_op == "erase" else "w"))
        ft_base = ftype.split(":", 1)[0].strip().lower()
        op_kind = p.get("operation_kind") or (
            "erase"
            if ft_base in ("e", "a", "interrupted_erase", "multi_sector_atomicity")
            else "program"
        )
        label = FAULT_LABELS.get(ftype, ftype)
        if ftype.startswith("w:ss:"):
            label = "security_state_erase"
        at = int(p.get("fault_requested", p.get("fault_at", 0)))
        initial_outcome, final_outcome = _boot_span_outcomes(p)
        injected = bool(p.get("fault_injected", False))
        disposition, reason = point_status(p)
        issue = not disposition and result_has_issues(p, expected_outcome)
        state = "idle" if disposition else ("alert" if issue else "safe")
        color = {"idle": "#52606d", "alert": "#ff4d6d", "safe": "#37f6a0"}[state]
        pt_lbl = point_label(p)
        if initial_outcome == final_outcome:
            title = (
                f"point={pt_lbl} kind={op_kind} type={label} fp={at} "
                f"outcome={final_outcome} injected={injected}"
            )
        else:
            title = (
                f"point={pt_lbl} kind={op_kind} type={label} fp={at} "
                f"initial={initial_outcome} final={final_outcome} injected={injected}"
            )
        if reason:
            title += " " + reason
        explanation = p.get("failure_explanation")
        if explanation:
            text = explanation["message"]
            title += " " + text
            explanations.append(
                "<details><summary>" + html.escape(point_label(p) + " — " + text)
                + "</summary><pre>" + html.escape(json.dumps(explanation, indent=2))
                + "</pre></details>"
            )
        elif "previous_image" in (initial_outcome, final_outcome):
            title += " " + PREVIOUS_IMAGE_EXPLANATION
        cells.append(
            "<div class='cell cell-{}' style='--cell-color:{}' title='{}' "
            "aria-label='{}'></div>".format(
                state,
                color,
                html.escape(title, quote=True),
                html.escape(title, quote=True),
            )
        )

    return (
        "<div class='telemetry-heading'><span>fault-point telemetry</span>"
        f"<code>{len(points):04d} returned non-control result records</code></div>"
        "<div class='grid' role='img' aria-label='Fault point outcome grid'>"
        + "".join(cells)
        + "</div>"
        "<div class='legend'>"
        "<span><i class='key-safe'></i> recovered</span>"
        "<span><i class='key-alert'></i> finding</span>"
        "<span><i class='key-idle'></i> not injected</span>"
        "</div>" + "".join(explanations)
    )


def render_success_effect_panel(results: List[Dict[str, Any]]) -> str:
    """Render function-return contract telemetry and failures."""
    rows = []
    for result in results:
        if not isinstance(result, dict):
            continue
        signals = result.get("signals") or {}
        probes = signals.get("function_return_probes") if isinstance(signals, dict) else None
        violations = [
            v for v in (result.get("invariant_violations") or [])
            if isinstance(v, dict) and v.get("name") == "success_implies_effect"
        ]
        if not isinstance(probes, dict) and not violations:
            continue
        for violation in violations or [{}]:
            details = violation.get("details") or {}
            label = details.get("probe", "")
            probe = probes.get(label, {}) if isinstance(probes, dict) else {}
            raw_values = probe.get("raw_values") or []
            return_value = details.get("return_value_text") or ("0x{:08X}".format(_as_int(raw_values[-1])) if raw_values else "—")
            condition = (details.get("conditions") or [{}])[0]
            point_desc = (
                f"{point_label(result)} ({result['fault_address']})"
                if result.get("fault_address") and not result.get("is_control") and "fault_at" in result
                else (
                    point_label(result)
                    if not result.get("is_control") and "fault_at" in result
                    else str(result.get("fault_address") or result.get("fault_at") or "control")
                )
            )
            rows.append(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                    html.escape(str(details.get("contract") or "—")),
                    html.escape(str(label or "—")),
                    html.escape(str(return_value)),
                    html.escape(str(condition.get("pre_value", "—"))),
                    html.escape(str(condition.get("post_value", "—"))),
                    html.escape(point_desc),
                )
            )
    if not rows:
        return ""
    return (
        "<div class='telemetry-heading'><span>success-implies-effect contracts</span>"
        "<code>return / pre / post</code></div>"
        "<table class='telemetry-table'><thead><tr>"
        "<th>contract</th><th>probe</th><th>return</th><th>pre</th><th>post</th><th>fault point</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
    )


def render_multi_component_panel(payload: Dict[str, Any]) -> str:
    """Render joined component outcomes and semantic version evidence."""
    if not payload.get("multi_component"):
        return ""
    combined_results = payload.get("combined_results") or []
    if not isinstance(combined_results, list):
        return ""
    rows = []
    control_state = payload.get("control_state") or {}
    if isinstance(control_state, dict):
        for name, component in control_state.items():
            if not isinstance(component, dict):
                continue
            state = component.get("semantic_state")
            if not isinstance(state, dict):
                state = component.get("nvm_state")
            if not isinstance(state, dict):
                state = {}
            rows.append(
                "<tr><td>control</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>".format(
                    html.escape(str(name)),
                    html.escape(str(component.get("boot_outcome") or "unknown")),
                    html.escape(json.dumps(state, sort_keys=True, separators=(",", ":"))),
                    html.escape(str(state.get("version", "—"))),
                )
            )
    for combined in combined_results:
        if not isinstance(combined, dict):
            continue
        per_component = combined.get("per_component") or {}
        if not isinstance(per_component, dict):
            continue
        for name, component in per_component.items():
            if not isinstance(component, dict):
                continue
            state = component.get("semantic_state")
            if not isinstance(state, dict):
                state = component.get("nvm_state")
            if not isinstance(state, dict):
                state = {}
            version = state.get("version", "—")
            rows.append(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>".format(
                    html.escape(str(combined.get("faulted_component") or "control")),
                    html.escape(str(name)),
                    html.escape(str(component.get("boot_outcome") or "unknown")),
                    html.escape(json.dumps(state, sort_keys=True, separators=(",", ":"))),
                    html.escape(str(version)),
                )
            )
    if not rows:
        return ""
    return (
        "<div class='telemetry-heading'><span>multi-component state relations</span>"
        "<code>joined outcomes / observed versions</code></div>"
        "<table class='telemetry-table'><thead><tr>"
        "<th>faulted component</th><th>component</th><th>boot outcome</th>"
        "<th>observed state</th><th>version</th>"
        "</tr></thead><tbody>{}</tbody></table>".format("".join(rows))
    )


def render_terminal_error_panel(payload: Dict[str, Any]) -> str:
    """Render emitted callsite, control, and sink telemetry."""
    rows = []
    all_results = list(payload.get("runtime_sweep_results", []))
    # The dedicated campaign is kept separately from the ordinary runtime
    # sweep so its instruction-skip evidence is not lost in the HTML report.
    all_results.extend(payload.get("terminal_error_results", []))
    for result in all_results:
        signals = result.get("signals") if isinstance(result, dict) else None
        paths = signals.get("terminal_error_paths") if isinstance(signals, dict) else None
        if not isinstance(paths, dict):
            continue
        for name, item in paths.items():
            rows.append(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>".format(
                    html.escape(str(name)),
                    html.escape(str(item.get("last_callsite") or item.get("selected_callsite") or "—")),
                    "yes" if item.get("callsite_reached") else "no",
                    "yes" if item.get("control_terminal") else "no",
                    html.escape(str(item.get("first_forbidden_sink") or "—")),
                    html.escape(str(item.get("snapshot_identity_hash") or "—")),
                )
            )
    if not rows:
        return ""
    return (
        "<div class='telemetry-heading'><span>terminal-error escape</span>"
        "<code>emitted callsite / sink observation</code></div>"
        "<table class='telemetry-table'><thead><tr>"
        "<th>campaign</th><th>callsite</th><th>reached</th><th>terminal</th><th>first sink</th><th>snapshot hash</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
    )


def _format_first_reached_cell(entry: Any) -> str:
    if not isinstance(entry, dict):
        return "—"
    label = str(
        entry.get("label")
        or entry.get("chain")
        or entry.get("state_identity")
        or ""
    ).strip()
    if not label and entry.get("fault_at") is not None:
        kind_tag = entry.get("fault_type") or entry.get("operation_kind") or "w"
        label = f"{kind_tag}@{entry.get('fault_at')}"
    boot_index = entry.get("boot_index")
    if not label and boot_index is not None:
        label = f"boot {boot_index}"
    elif label and boot_index is not None:
        label = f"{label} (boot {boot_index})"
    return html.escape(label or "—")


def render_recovery_coverage_panel(payload: Dict[str, Any]) -> str:
    """Render per-function, per-line, and coverage-vs-boots recovery coverage report."""
    cov = payload.get("recovery_coverage")
    if not isinstance(cov, dict):
        cov = (
            (payload.get("summary") or {})
            .get("runtime_sweep", {})
            .get("recovery_coverage")
        )
    if not isinstance(cov, dict) or not cov.get("enabled"):
        return ""

    granularity = str(cov.get("granularity") or "function_only")
    mechanism = str(cov.get("mechanism") or "oneshot_address_hooks")
    line_info_available = bool(cov.get("line_info_available"))
    line_info_notice = cov.get("line_info_notice")

    fn_sum = cov.get("function_summary") or {}
    bb_sum = cov.get("basic_block_summary") or {}
    ln_sum = cov.get("line_summary") or {}
    overhead = cov.get("recording_overhead") or {}
    state_search = cov.get("state_search") or {}

    mean_overhead_ms = _as_float(overhead.get("mean_recording_overhead_s")) * 1000.0
    overhead_ratio_pct = _as_float(overhead.get("overhead_ratio")) * 100.0

    notice_html = ""
    if not line_info_available:
        notice_text = str(
            line_info_notice
            or "ELF lacks DWARF line information (.debug_line); reporting coverage per function only."
        )
        notice_html = (
            "<p class='path'><span>line info</span> "
            f"{html.escape(notice_text)}</p>"
        )

    search_meta_html = ""
    if isinstance(state_search, dict) and state_search.get("order"):
        plateau_cfg = state_search.get("max_boots_without_new_coverage")
        plateau_str = "disabled" if plateau_cfg is None else f"{_as_int(plateau_cfg)} boots"
        stopped_str = str(state_search.get("stopped_reason") or "completed")
        search_meta_html = (
            "<p class='path'>"
            f"<span>search order</span> {html.escape(str(state_search.get('order')))} &nbsp; "
            f"<span>plateau limit</span> {html.escape(plateau_str)} &nbsp; "
            f"<span>stopped reason</span> {html.escape(stopped_str)}"
            "</p>"
        )

    line_metric_html = ""
    if line_info_available and isinstance(ln_sum, dict):
        line_metric_html = (
            f"<div class='metric'><b>lines (control / cut-only / never)</b>"
            f"<span>{_as_int(ln_sum.get('executed_by_control_count'))} / "
            f"{_as_int(ln_sum.get('executed_only_under_cut_count'))} / "
            f"{_as_int(ln_sum.get('never_executed_by_cut_count'))}</span>"
            f"<small>{_as_int(ln_sum.get('total'))} total source lines in scope</small></div>"
        )

    metrics_html = (
        "<div class='metrics'>"
        f"<div class='metric'><b>functions (control / cut-only / never)</b>"
        f"<span>{_as_int(fn_sum.get('executed_by_control_count'))} / "
        f"{_as_int(fn_sum.get('executed_only_under_cut_count'))} / "
        f"{_as_int(fn_sum.get('never_executed_by_cut_count'))}</span>"
        f"<small>{_as_int(fn_sum.get('total'))} functions in scope</small></div>"
        f"{line_metric_html}"
        f"<div class='metric'><b>basic blocks (cut / total)</b>"
        f"<span>{_as_int(bb_sum.get('executed_by_cut_count'))} / "
        f"{_as_int(bb_sum.get('total'))}</span>"
        f"<small>{_as_int(bb_sum.get('executed_only_under_cut_count'))} cut-only, "
        f"{_as_int(bb_sum.get('never_executed_by_cut_count'))} never by cut</small></div>"
        f"<div class='metric'><b>recording overhead</b>"
        f"<span>{mean_overhead_ms:.2f} ms/boot</span>"
        f"<small>{html.escape(mechanism)} ({overhead_ratio_pct:.1f}% of boot time)</small></div>"
        "</div>"
    )

    fn_rows: List[str] = []
    for fn in cov.get("functions") or []:
        if not isinstance(fn, dict):
            continue
        status = str(fn.get("classification") or fn.get("status") or "unknown")
        addr_span = "{}..{}".format(
            fn.get("start_address") or "—",
            fn.get("end_address") or "—",
        )
        blocks_summary = "{} / {} / {} / {}".format(
            _as_int(fn.get("control_basic_blocks")),
            _as_int(fn.get("cut_basic_blocks")),
            _as_int(fn.get("cut_only_basic_blocks")),
            _as_int(fn.get("total_basic_blocks")),
        )
        fn_rows.append(
            "<tr>"
            f"<td><code>{html.escape(str(fn.get('name') or fn.get('id') or '—'))}</code></td>"
            f"<td><code>{html.escape(addr_span)}</code></td>"
            f"<td><code>{html.escape(status)}</code></td>"
            f"<td>{html.escape(blocks_summary)}</td>"
            f"<td>{_format_first_reached_cell(fn.get('first_reached_by'))}</td>"
            f"<td>{_format_first_reached_cell(fn.get('first_cut_only_block_reached_by'))}</td>"
            "</tr>"
        )
    if not fn_rows:
        fn_rows.append("<tr><td colspan='6'>No functions in configured scope.</td></tr>")

    fn_table_html = (
        "<div class='table-wrap'><table><thead><tr>"
        "<th>Function</th><th>Address Range</th><th>Classification</th>"
        "<th>Blocks (ctrl / cut / cut-only / total)</th>"
        "<th>First Reached By</th><th>First Cut-Only Block Reached By</th>"
        "</tr></thead><tbody>" + "".join(fn_rows) + "</tbody></table></div>"
    )

    lines_table_html = ""
    if line_info_available:
        ln_rows: List[str] = []
        for ln in cov.get("lines") or []:
            if not isinstance(ln, dict):
                continue
            status = str(ln.get("classification") or ln.get("status") or "unknown")
            loc = "{}:{}".format(
                ln.get("file") or "unknown", _as_int(ln.get("line"))
            )
            addr_span = "{}..{}".format(
                ln.get("start_address") or "—",
                ln.get("end_address") or "—",
            )
            ln_rows.append(
                "<tr>"
                f"<td><code>{html.escape(loc)}</code></td>"
                f"<td><code>{html.escape(str(ln.get('function') or '—'))}</code></td>"
                f"<td><code>{html.escape(addr_span)}</code></td>"
                f"<td><code>{html.escape(status)}</code></td>"
                f"<td>{_format_first_reached_cell(ln.get('first_reached_by'))}</td>"
                "</tr>"
            )
        if not ln_rows:
            ln_rows.append("<tr><td colspan='5'>No source lines in configured scope.</td></tr>")
        lines_table_html = (
            "<div class='telemetry-heading'><span>recovery coverage by source line</span>"
            "<code>DWARF .debug_line attribution</code></div>"
            "<div class='table-wrap'><table><thead><tr>"
            "<th>Source Line</th><th>Function</th><th>Address Range</th>"
            "<th>Classification</th><th>First Reached By</th>"
            "</tr></thead><tbody>" + "".join(ln_rows) + "</tbody></table></div>"
        )

    boot_rows: List[str] = []
    for boot in cov.get("coverage_by_boot") or []:
        if not isinstance(boot, dict):
            continue
        fallback_kind = boot.get("fault_type") or boot.get("operation_kind") or "point"
        point_label_text = str(
            boot.get("label")
            or boot.get("chain")
            or f"{fallback_kind}@{boot.get('fault_at', '?')}"
        )
        cum_lines_cell = (
            f"<td>{_as_int(boot.get('cumulative_lines'))}</td>"
            if line_info_available
            else ""
        )
        boot_rows.append(
            "<tr>"
            f"<td>{_as_int(boot.get('boot_index'))}</td>"
            f"<td><code>{html.escape(point_label_text)}</code></td>"
            f"<td>{_as_int(boot.get('boot_basic_blocks'))}</td>"
            f"<td>{_as_int(boot.get('new_basic_blocks'))}</td>"
            f"<td>{_as_int(boot.get('cumulative_basic_blocks'))}</td>"
            f"<td>{_as_int(boot.get('cumulative_functions'))}</td>"
            f"{cum_lines_cell}"
            f"<td>{html.escape(str(boot.get('boot_outcome') or '—'))}</td>"
            "</tr>"
        )
    boots_table_html = ""
    if boot_rows:
        cum_lines_header = "<th>Cumulative Lines</th>" if line_info_available else ""
        boots_table_html = (
            "<div class='telemetry-heading'><span>recovery coverage vs. boots</span>"
            "<code>cumulative code reached per recovery boot</code></div>"
            "<div class='table-wrap'><table><thead><tr>"
            "<th>Boot</th><th>Point / State</th><th>Boot Blocks</th>"
            "<th>New Blocks</th><th>Cumulative Blocks</th>"
            f"<th>Cumulative Functions</th>{cum_lines_header}<th>Outcome</th>"
            "</tr></thead><tbody>" + "".join(boot_rows) + "</tbody></table></div>"
        )

    return (
        "<div class='telemetry-heading'><span>recovery code coverage</span>"
        f"<code>{html.escape(granularity)} // {html.escape(mechanism)}</code></div>"
        f"{notice_html}"
        f"{search_meta_html}"
        f"{metrics_html}"
        f"{fn_table_html}"
        f"{lines_table_html}"
        f"{boots_table_html}"
    )


def render_point_counts_panel(payload: Dict[str, Any]) -> str:
    """Render per-kind execution and calibration counts from the JSON block."""
    block = payload.get("summary", {}).get("runtime_sweep", {}).get("point_counts")
    if not isinstance(block, dict):
        return ""
    rows = []
    for row in point_count_rows(block):
        skip_reasons = ", ".join(
            "{}={}".format(reason, count)
            for reason, count in sorted((row.get("skip_reasons") or {}).items())
        )
        if not skip_reasons:
            skip_reasons = "zero planned points" if row.get("zero_planned_points") else "—"
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(row['label']))}</td>"
            f"<td>{_as_int(row.get('requested'))}</td>"
            f"<td>{_as_int(row.get('run'))}</td>"
            f"<td>{_as_int(row.get('evaluated'))}</td>"
            f"<td>{_as_int(row.get('skipped'))}</td>"
            f"<td>{_as_int(row.get('infrastructure_error'))}</td>"
            f"<td>{_as_int(row.get('timeout'))}</td>"
            f"<td>{_as_int(row.get('reused'))}</td>"
            f"<td>{_as_int(row.get('missing'))}</td>"
            f"<td>{_as_int(row.get('issues'))}</td>"
            f"<td>{html.escape(skip_reasons)}</td>"
            "</tr>"
        )
    if not rows:
        rows.append("<tr><td colspan='11'>No requested or returned points.</td></tr>")

    mode_rows = []
    for row in point_count_rows(block):
        for mode, mode_counts in (row.get("modes") or {}).items():
            if not any(
                _as_int(mode_counts.get(field))
                for field in ("planned", "evaluated", "judged", "findings")
            ):
                continue
            mode_rows.append(
                "<tr>"
                f"<td>{html.escape(str(row['label']))}</td>"
                f"<td>{html.escape(str(mode))}</td>"
                f"<td>{_as_int(mode_counts.get('planned'))}</td>"
                f"<td>{_as_int(mode_counts.get('evaluated'))}</td>"
                f"<td>{_as_int(mode_counts.get('judged'))}</td>"
                f"<td>{_as_int(mode_counts.get('findings'))}</td>"
                "</tr>"
            )
    mode_table = ""
    if mode_rows:
        mode_table = (
            "<div class='telemetry-heading'><span>point counts by torn-word mode</span>"
            "<code>planned / evaluated / judged / findings</code></div>"
            "<div class='table-wrap'><table><thead><tr>"
            "<th>Kind</th><th>Mode</th><th>Planned</th><th>Evaluated</th>"
            "<th>Judged</th><th>Findings</th>"
            "</tr></thead><tbody>" + "".join(mode_rows) + "</tbody></table></div>"
        )

    cross_checks = block.get("trace_replay_cross_checks") or {}
    cross_check_row = (
        "<tr>"
        f"<td>{_as_int(cross_checks.get('run'))}</td>"
        f"<td>{_as_int(cross_checks.get('passed'))}</td>"
        f"<td>{_as_int(cross_checks.get('failed'))}</td>"
        "</tr>"
    )

    calibration_rows = []
    calibration = block.get("calibration") or {}
    for operation, label in (("program", "writes"), ("erase", "erases")):
        row = calibration.get(operation) or {}
        representation = ", ".join(row.get("representation") or []) or "none"
        calibration_rows.append(
            "<tr>"
            f"<td>{label}</td>"
            f"<td>{_as_int(row.get('calibrated'))}</td>"
            f"<td>{_as_int(row.get('planned_range'))}</td>"
            f"<td>{_as_int(row.get('cut_directly'))}</td>"
            f"<td>{_as_int(row.get('represented_without_cut'))}</td>"
            f"<td>{_as_int(row.get('outside_planned_range'))}</td>"
            f"<td>{_as_int(row.get('not_cut_or_represented'))}</td>"
            f"<td>{html.escape(representation)}</td>"
            "</tr>"
        )

    fcs = block.get("first_cut_states") or {}
    fcs_rows = []
    for operation, label in (("program", "writes"), ("erase", "erases")):
        d_row = fcs.get(operation) if isinstance(fcs.get(operation), dict) else {}
        d_tested = _as_int(d_row.get("tested_states"))
        d_distinct = _as_int(d_row.get("distinct_states"))
        fcs_rows.append(
            "<tr>"
            f"<td>{label}</td>"
            f"<td>{_as_int(d_row.get('candidate_cuts'))}</td>"
            f"<td>{d_distinct}</td>"
            f"<td>{_as_int(d_row.get('planned_states'))}</td>"
            f"<td>{d_tested}</td>"
            f"<td>{_as_int(d_row.get('duplicate_cuts'))}</td>"
            f"<td>{_as_int(d_row.get('capped_states'))}</td>"
            f"<td>{d_tested} of {d_distinct} distinct first-cut states tested</td>"
            "</tr>"
        )
    tot_tested = _as_int(fcs.get("tested_states"))
    tot_distinct = _as_int(fcs.get("distinct_states"))
    fcs_rows.append(
        "<tr>"
        "<td>total</td>"
        f"<td>{_as_int(fcs.get('candidate_cuts'))}</td>"
        f"<td>{tot_distinct}</td>"
        f"<td>{_as_int(fcs.get('planned_states'))}</td>"
        f"<td>{tot_tested}</td>"
        f"<td>{_as_int(fcs.get('duplicate_cuts'))}</td>"
        f"<td>{_as_int(fcs.get('capped_states'))}</td>"
        f"<td>{tot_tested} of {tot_distinct} distinct first-cut states tested</td>"
        "</tr>"
    )

    return (
        "<div class='telemetry-heading'><span>point counts by kind</span>"
        "<code>requested / run / evaluated</code></div>"
        "<div class='table-wrap'><table><thead><tr>"
        "<th>Kind</th><th>Requested</th><th>Run</th><th>Evaluated</th>"
        "<th>Skipped</th><th>Infrastructure error</th><th>Timeout</th>"
        "<th>Reused</th><th>Missing</th><th>Issues</th><th>Skip reasons</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
        f"{mode_table}"
        "<div class='telemetry-heading'><span>trace replay cross-checks</span>"
        "<code>separate from fault-point counts</code></div>"
        "<div class='table-wrap'><table><thead><tr>"
        "<th>Run</th><th>Passed</th><th>Failed</th>"
        "</tr></thead><tbody>" + cross_check_row + "</tbody></table></div>"
        "<div class='telemetry-heading'><span>calibration operation coverage</span>"
        "<code>direct cuts and representation</code></div>"
        "<div class='table-wrap'><table><thead><tr>"
        "<th>Operation</th><th>Calibrated</th><th>Planned range</th>"
        "<th>Cut directly</th>"
        "<th>Represented without cutting</th><th>Outside planned range</th>"
        "<th>Not cut or represented</th><th>Representation</th>"
        "</tr></thead><tbody>" + "".join(calibration_rows) + "</tbody></table></div>"
        "<div class='telemetry-heading'><span>first-cut persistent states</span>"
        f"<code>{tot_tested} of {tot_distinct} distinct first-cut states tested</code></div>"
        "<div class='table-wrap'><table><thead><tr>"
        "<th>Domain</th><th>Candidate cuts</th><th>Distinct states</th>"
        "<th>Planned states</th><th>Tested states</th><th>Duplicate cuts</th>"
        "<th>Capped states</th><th>Coverage</th>"
        "</tr></thead><tbody>" + "".join(fcs_rows) + "</tbody></table></div>"
    )


def render_flash_wear_panel(payload: Dict[str, Any]) -> str:
    from flash_wear import run_wear_evidence

    evidence = run_wear_evidence(payload)
    if evidence is None:
        return ""

    def units(rows, projection):
        body = []
        for row in rows:
            addr = row.get("address")
            label = f"0x{addr:08X}" if addr is not None else f"+0x{row['offset']:X}"
            issuers = ", ".join(
                f"{item.get('function', 'unknown')} ({item['pc']:#x}, {item['erases']})"
                if item.get("pc") is not None else f"unknown ({item['erases']})"
                for item in row["issuers"]
            )
            updates = f"<td>{row.get('updates_to_endurance') or '—'}</td>" if projection else ""
            body.append(f"<tr><td>{label}</td><td>{row['size']}</td><td>{row['erases']}</td>"
                        f"{updates}<td>{html.escape(issuers)}</td></tr>")
        updates_header = "<th>Updates to endurance</th>" if projection else ""
        return ("<table><thead><tr><th>Address</th><th>Bytes</th><th>Erases</th>"
                f"{updates_header}<th>Issuing function, PC and erases</th></tr></thead>"
                f"<tbody>{''.join(body)}</tbody></table>")

    failure = evidence.get("first_failure")
    failure_text = (f"First failure in cycle {failure['cycle']} during {failure['phase']} "
                    f"at sector offset 0x{failure['offset']:X}" if failure else "No wear failure observed")
    cycles = evidence.get("cycles") or []
    campaign = ""
    if cycles:
        campaign = ("<details><summary>Cycle observations and cumulative wear</summary>"
                    f"{units(evidence['cumulative_sectors'], False)}"
                    f"<pre>{html.escape(json.dumps(cycles, indent=2))}</pre></details>")
    return (
        "<section><h3>Flash wear</h3>"
        f"<p>{evidence['total_erases']} erases in the first update. "
        f"{evidence['emulated_cycles']} of {evidence['requested_cycles']} cycles emulated. "
        f"{html.escape(failure_text)}.</p>"
        f"<details><summary>Erases by sector for the first update</summary>"
        f"{units(evidence['sectors'], True)}</details>{campaign}</section>"
    )


def render_fault_evidence_panel(payload: Dict[str, Any]) -> str:
    """Render per-point fault evidence keeping program and erase cuts distinct."""
    sweep = (payload.get("summary") or {}).get("runtime_sweep") or {}
    summary_items = sweep.get("fault_evidence")
    rows_out: List[str] = []
    results = [
        r for r in (payload.get("runtime_sweep_results") or [])
        if isinstance(r, dict) and not r.get("is_control")
    ]
    if results and any(
        isinstance(r.get("mram_fault_evidence"), dict)
        or isinstance(r.get("fault_snapshot"), dict)
        or isinstance(r.get("marginal_operations"), dict)
        for r in results
    ):
        for r in results:
            ev = r.get("mram_fault_evidence") if isinstance(r.get("mram_fault_evidence"), dict) else {}
            snap = r.get("fault_snapshot") if isinstance(r.get("fault_snapshot"), dict) else {}
            marginal = r.get("marginal_operations") if isinstance(r.get("marginal_operations"), dict) else {}
            marginal_ops = marginal.get("operations") or []
            marginal_op = marginal_ops[0] if marginal_ops and isinstance(marginal_ops[0], dict) else {}
            if not ev and not snap and not marginal_op:
                continue
            raw_op = str(
                r.get("operation_kind")
                or ev.get("operation_kind")
                or marginal_op.get("operation_kind")
                or ""
            ).strip().lower()
            ft = str(r.get("fault_type") or ("e" if raw_op == "erase" else "w"))
            ft_base = ft.split(":", 1)[0].strip().lower()
            op_kind = (
                r.get("operation_kind")
                or ev.get("operation_kind")
                or marginal_op.get("operation_kind")
                or (
                    "erase"
                    if ft_base in ("e", "a", "interrupted_erase", "multi_sector_atomicity")
                    else "program"
                )
            )
            addr = (
                ev.get("erase_address")
                or ev.get("program_address")
                or marginal_op.get("address")
                or r.get("fault_address")
                or "—"
            )
            width = (
                ev.get("erase_size")
                if ev.get("erase_size") is not None
                else ev.get("program_width", marginal_op.get("width"))
            )
            pre_hex = (
                ev.get("pre_erase_bytes")
                if ev.get("pre_erase_bytes") is not None
                else ev.get(
                    "pre_program_bytes", marginal_op.get("pre_operation_bytes")
                )
            )
            post_hex = (
                ev.get("post_fault_bytes")
                if ev.get("post_fault_bytes") is not None
                else ev.get("post_erase_bytes", marginal_op.get("decayed_bytes"))
            )
            uncorr = (
                ", ".join(str(u) for u in (ev.get("uncorrectable_words") or snap.get("uncorrectable_words") or []))
                or str(ev.get("uncorrectable_word_address") or "")
                or ", ".join(
                    str(word.get("address"))
                    for word in (marginal_op.get("ecc_words") or [])
                    if word.get("classification") == "uncorrectable"
                )
                or ("yes" if ev.get("word_marked_uncorrectable") else "—")
            )
            sha = str(snap.get("sha256") or "—")
            _, final_outcome = _boot_span_outcomes(r)
            rows_out.append(
                "<tr>"
                f"<td><code>{html.escape(point_label(r))}</code></td>"
                f"<td><code>{html.escape(str(op_kind))}</code></td>"
                f"<td>{html.escape(str(r.get('fault_at', '—')))}</td>"
                f"<td><code>{html.escape(str(addr))}</code></td>"
                f"<td>{html.escape(str(width if width is not None else '—'))}</td>"
                f"<td><code>{html.escape(str(pre_hex or '—'))}</code></td>"
                f"<td><code>{html.escape(str(post_hex or '—'))}</code></td>"
                f"<td><code>{html.escape(uncorr)}</code></td>"
                f"<td><code>{html.escape(sha)}</code></td>"
                f"<td><code>{html.escape(str(final_outcome))}</code></td>"
                "</tr>"
            )
    elif isinstance(summary_items, list) and summary_items:
        for item in summary_items:
            if not isinstance(item, dict):
                continue
            op_kind = str(item.get("operation_kind") or "program")
            code = "e" if op_kind == "erase" else "w"
            pt = f"{code}[{item.get('fault_at')}]"
            addr = item.get("erase_address") or item.get("fault_address") or "—"
            width = (
                item.get("erase_size")
                if item.get("erase_size") is not None
                else item.get("program_width")
            )
            pre_hex = item.get("pre_erase_bytes") or item.get("pre_program_bytes") or "—"
            post_hex = item.get("post_fault_bytes") or "—"
            uncorr = (
                ", ".join(str(u) for u in (item.get("uncorrectable_words") or []))
                or str(item.get("uncorrectable_word_address") or "")
                or ("yes" if item.get("word_marked_uncorrectable") else "—")
            )
            sha = str(item.get("snapshot_sha256") or "—")
            rows_out.append(
                "<tr>"
                f"<td><code>{html.escape(pt)}</code></td>"
                f"<td><code>{html.escape(op_kind)}</code></td>"
                f"<td>{html.escape(str(item.get('fault_at', '—')))}</td>"
                f"<td><code>{html.escape(str(addr))}</code></td>"
                f"<td>{html.escape(str(width if width is not None else '—'))}</td>"
                f"<td><code>{html.escape(str(pre_hex))}</code></td>"
                f"<td><code>{html.escape(str(post_hex))}</code></td>"
                f"<td><code>{html.escape(uncorr)}</code></td>"
                f"<td><code>{html.escape(sha)}</code></td>"
                f"<td><code>{html.escape(str(item.get('boot_outcome') or '—'))}</code></td>"
                "</tr>"
            )
    if not rows_out:
        return ""
    return (
        "<div class='telemetry-heading'><span>fault evidence</span>"
        "<code>per-point unit / before / after / snapshot</code></div>"
        "<div class='table-wrap'><table><thead><tr>"
        "<th>Point</th><th>Kind</th><th>Index</th><th>Address</th><th>Width / Size</th>"
        "<th>Before</th><th>After</th><th>Uncorrectable</th><th>Snapshot SHA-256</th><th>Outcome</th>"
        "</tr></thead><tbody>" + "".join(rows_out) + "</tbody></table></div>"
    )


def render_audit_card(path: Path, payload: Dict[str, Any], mapping=None) -> Tuple[str, Dict[str, Any]]:
    sweep = payload.get("summary", {}).get("runtime_sweep", {})
    profile = str(payload.get("profile", path.stem))
    bricks = int(sweep.get("bricks", 0))
    total = int(sweep.get("total_fault_points", 0))
    brick_rate = float(sweep.get("brick_rate", 0.0)) * 100.0
    verdict = str(payload.get("verdict", "unknown"))
    control = sweep.get("control", {})
    control_initial_outcome, control_final_outcome = _boot_span_outcomes(control)
    issues = int(sweep.get("issue_points", bricks) or 0)
    recoveries = int(sweep.get("recoveries", max(total - bricks, 0)) or 0)
    status_css = status_class(verdict)
    point_counts = sweep.get("point_counts") or {}
    count_totals = point_counts.get("totals") or {}
    evaluated_points = int(count_totals.get("evaluated", total) or 0)
    counted_issues = int(count_totals.get("issues", issues) or 0)
    finding_stages_summary = sweep.get("finding_stages_summary")
    finding_stages_html = (
        f"<p>{html.escape(finding_stages_summary)}</p>"
        if isinstance(finding_stages_summary, str) else ""
    )

    ownership_slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", profile).strip("-") or "report"
    ownership_anchor = f"ownership-layout-{ownership_slug}"
    ownership_panel = render_ownership_layout_panel(payload, anchor_id=ownership_anchor)
    verdict_html = _render_verdict_html(
        verdict, ownership_anchor if ownership_panel else None
    )

    metrics = (
        "<div class='metrics'>"
        f"<div class='metric metric-primary {status_css}'><b>verdict</b><span>{verdict_html}</span></div>"
        f"<div class='metric'><b>evaluated points</b><span>{evaluated_points}</span><small>all listed kinds</small></div>"
        f"<div class='metric'><b>main-runtime recoveries</b><span>{recoveries}</span><small>injected main-runtime paths</small></div>"
        f"<div class='metric'><b>issue points</b><span>{counted_issues}</span><small>all listed kinds</small></div>"
        f"<div class='metric'><b>main-runtime brick rate</b><span>{brick_rate:.1f}%</span><small>{bricks}/{total} injected main-runtime points</small></div>"
        f"<div class='metric'><b>control span</b><span class='outcome-span'>"
        f"{html.escape(control_initial_outcome)} <em>→</em> {html.escape(control_final_outcome)}"
        "</span><small>initial → final</small></div>"
        "</div>"
    )

    grid = render_fault_grid(
        [row for campaign in CAMPAIGNS for row in payload.get(campaign, [])],
        (payload.get("expect") or {}).get("control_outcome") or "success",
    )

    rc_cfg = payload.get("rc_injection_config") or {}
    rc_panel = ""
    if isinstance(rc_cfg, dict) and rc_cfg.get("symbols"):
        rc_results = [
            item.get("rc_injection")
            for item in payload.get("runtime_sweep_results", [])
            if isinstance(item, dict) and isinstance(item.get("rc_injection"), dict)
        ]
        applied = sum(1 for item in rc_results if item.get("applied"))
        applied_functions = []
        for item in rc_results:
            if item.get("applied") and item.get("applied_symbol"):
                address = _as_int(item.get("applied_return_address")) & 0xFFFFFFFF
                applied_functions.append(
                    "{}@0x{:08X}".format(item.get("applied_symbol"), address)
                )
        applied_text = ", ".join(dict.fromkeys(applied_functions)) or "none"
        rc_panel = (
            "<div class='telemetry-heading'><span>rc-injection contract</span>"
            "<code>configured / applied</code></div>"
            "<p class='path'><span>symbols</span> {} &nbsp; "
            "<span>return</span> 0x{:08X} / r{} &nbsp; "
            "<span>policy</span> {} &nbsp; "
            "<span>applied</span> {} &nbsp; "
            "<span>function</span> {}</p>"
        ).format(
            html.escape(", ".join(str(value) for value in rc_cfg.get("symbols", []))),
            _as_int(rc_cfg.get("return_value")) & 0xFFFFFFFF,
            _as_int(rc_cfg.get("return_register")),
            html.escape(str(rc_cfg.get("severity_model") or "security")),
            applied,
            html.escape(applied_text),
        )

    card = (
        f"<section class='card audit-card {status_css}'>"
        "<header class='card-header'><div>"
        "<p class='eyebrow'>target // boot integrity</p>"
        f"<h2>{html.escape(profile)}</h2>"
        f"<p class='path'><span>source</span> {html.escape(str(path))}</p>"
        "</div>"
        f"<div class='verdict-sigil' aria-label='Verdict {html.escape(verdict, quote=True)}'>"
        f"<span>{verdict_html}</span></div></header>"
        f"{render_point_counts_panel(payload)}"
        f"{clause_html(clause_evidence(payload, mapping))}"
        f"{metrics}"
        f"{finding_stages_html}"
        f"{rc_panel}"
        f"{ownership_panel}"
        f"{render_security_erase_panel(payload)}"
        f"{render_boundary_campaign_panel(payload)}"
        f"{render_authorization_review_panel(payload)}"
        f"{render_success_effect_panel(payload.get('runtime_sweep_results', []))}"
        f"{render_multi_component_panel(payload)}"
        f"{render_terminal_error_panel(payload)}"
        f"{render_recovery_coverage_panel(payload)}"
        f"{render_flash_wear_panel(payload)}"
        f"{render_fault_evidence_panel(payload)}"
        f"{grid}"
        "</section>"
    )

    summary = {
        "profile": profile,
        "bricks": bricks,
        "total": total,
        "brick_rate": brick_rate,
        "verdict": verdict,
        "control_initial_outcome": control_initial_outcome,
        "control_final_outcome": control_final_outcome,
    }
    return card, summary


def render_self_test_card(path: Path, payload: Dict[str, Any]) -> str:
    total = int(payload.get("total_profiles", 0))
    passed = int(payload.get("passed", 0))
    failed = int(payload.get("failed", 0))

    rows = []
    for item in payload.get("results", []):
        profile = html.escape(str(item.get("profile", "")))
        verdict = html.escape(str(item.get("verdict", "")))
        reason = html.escape(str(item.get("reason", "")))
        css = "ok" if item.get("passed") else "bad"
        rows.append(
            f"<tr class='{css}'><td>{profile}</td><td>{verdict}</td><td>{reason}</td></tr>"
        )
        if item.get("point_counts"):
            panel = render_point_counts_panel({"summary": {"runtime_sweep": {"point_counts": item["point_counts"]}}})
            rows.append(f"<tr><td colspan='3'><details><summary>{profile} point counts</summary>{panel}</details></td></tr>")

    return (
        "<section class='card'>"
        "<p class='eyebrow'>system // validation suite</p>"
        "<h2>Self-Test Summary</h2>"
        f"<p class='path'><span>source</span> {html.escape(str(path))}</p>"
        "<div class='metrics'>"
        f"<div class='metric'><b>profiles</b><span>{total}</span></div>"
        f"<div class='metric status-pass'><b>passed</b><span>{passed}</span></div>"
        f"<div class='metric status-fail'><b>failed</b><span>{failed}</span></div>"
        "</div>"
        "<div class='table-wrap'><table><thead><tr><th>Profile</th><th>Verdict</th><th>Reason</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
        "</section>"
    )


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def render_matrix_card(path: Path, payload: Dict[str, Any]) -> str:
    totals = payload.get("totals", {})
    if not isinstance(totals, dict):
        totals = {}

    clusters = payload.get("clusters", [])
    if not isinstance(clusters, list):
        clusters = []
    defect_deltas = payload.get("defect_deltas", [])
    if not isinstance(defect_deltas, list):
        defect_deltas = []
    regressions = [d for d in defect_deltas if d.get("direction") == "worse"]

    metrics = (
        "<div class='metrics'>"
        f"<div class='metric'><b>cases</b><span>{_as_int(totals.get('cases_total', len(payload.get('cases', []))))}</span></div>"
        f"<div class='metric'><b>clusters</b><span>{len(clusters)}</span></div>"
        f"<div class='metric'><b>control mismatches</b><span>{_as_int(totals.get('cases_control_mismatch'))}</span></div>"
        f"<div class='metric'><b>defect deltas</b><span>{len(defect_deltas)}</span></div>"
        f"<div class='metric'><b>anomalous points</b><span>{_as_int(totals.get('anomalous_points_total'))}</span></div>"
        f"<div class='metric'><b>otadata suspicious</b><span>{_as_int(totals.get('otadata_suspicious_drift_points_total'))}</span></div>"
        "</div>"
    )

    top_cluster_rows: List[str] = []
    for idx, cluster in enumerate(clusters[:12], 1):
        signature = json.dumps(cluster.get("signature", {}), sort_keys=True)
        if len(signature) > 120:
            signature = signature[:117] + "..."
        top_cluster_rows.append(
            "<tr>"
            f"<td>{idx}</td>"
            f"<td>{html.escape(str(cluster.get('kind', '')))}</td>"
            f"<td>{_as_float(cluster.get('score')):.3f}</td>"
            f"<td>{_as_int(cluster.get('count'))}</td>"
            f"<td>{_as_int(cluster.get('case_count'))}</td>"
            f"<td><code>{html.escape(signature)}</code></td>"
            "</tr>"
        )
    if not top_cluster_rows:
        top_cluster_rows.append(
            "<tr><td colspan='6'>No clusters available.</td></tr>"
        )

    top_regression_rows: List[str] = []
    for idx, row in enumerate(regressions[:12], 1):
        deltas = row.get("deltas", {})
        if not isinstance(deltas, dict):
            deltas = {}
        top_regression_rows.append(
            "<tr>"
            f"<td>{idx}</td>"
            f"<td>{_as_float(row.get('delta_score')):.3f}</td>"
            f"<td>{html.escape(str(row.get('scenario_tag', '')))}</td>"
            f"<td>{html.escape(str(row.get('fault_preset', '')))}</td>"
            f"<td>{html.escape(str(row.get('criteria_preset', '')))}</td>"
            f"<td>{_as_float(deltas.get('failure_rate')):+.3f}</td>"
            f"<td>{_as_float(deltas.get('brick_rate')):+.3f}</td>"
            f"<td>{_as_int(deltas.get('control_mismatch')):+d}</td>"
            f"<td>{_as_int(deltas.get('control_outcome_shift')):+d}</td>"
            "</tr>"
        )
    if not top_regression_rows:
        top_regression_rows.append(
            "<tr><td colspan='9'>No worsening defect deltas detected.</td></tr>"
        )

    return (
        "<section class='card'>"
        "<p class='eyebrow'>matrix // attack surface</p>"
        "<h2>Exploratory Matrix Summary</h2>"
        f"<p class='path'><span>source</span> {html.escape(str(path))}</p>"
        f"{metrics}"
        "<h3>Top Clusters</h3>"
        "<div class='table-wrap'><table><thead><tr>"
        "<th>#</th><th>Kind</th><th>Score</th><th>Occurrences</th><th>Cases</th><th>Signature</th>"
        "</tr></thead><tbody>"
        f"{''.join(top_cluster_rows)}"
        "</tbody></table></div>"
        "<h3>Top Worsening Defect Deltas</h3>"
        "<div class='table-wrap'><table><thead><tr>"
        "<th>#</th><th>Score</th><th>Scenario</th><th>Fault</th><th>Criteria</th>"
        "<th>Δfailure</th><th>Δbrick</th><th>Δcontrol</th><th>Δcontrol_outcome</th>"
        "</tr></thead><tbody>"
        f"{''.join(top_regression_rows)}"
        "</tbody></table></div>"
        "</section>"
    )


def extract_matrix_summary(path: Path, payload: Dict[str, Any]) -> Dict[str, Any]:
    totals = payload.get("totals", {})
    if not isinstance(totals, dict):
        totals = {}
    clusters = payload.get("clusters", [])
    if not isinstance(clusters, list):
        clusters = []
    defect_deltas = payload.get("defect_deltas", [])
    if not isinstance(defect_deltas, list):
        defect_deltas = []
    regressions = [d for d in defect_deltas if d.get("direction") == "worse"]

    return {
        "path": str(path),
        "cases": _as_int(totals.get("cases_total", len(payload.get("cases", [])))),
        "clusters": len(clusters),
        "control_mismatches": _as_int(totals.get("cases_control_mismatch")),
        "defect_deltas": len(defect_deltas),
        "worse_deltas": len(regressions),
        "anomalous_points": _as_int(totals.get("anomalous_points_total")),
        "otadata_suspicious": _as_int(
            totals.get("otadata_suspicious_drift_points_total")
        ),
    }


def render_matrix_comparison(summaries: List[Dict[str, Any]]) -> str:
    if len(summaries) < 2:
        return ""
    rows = []
    for item in summaries:
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(item.get('path', '')))}</td>"
            f"<td>{_as_int(item.get('cases'))}</td>"
            f"<td>{_as_int(item.get('clusters'))}</td>"
            f"<td>{_as_int(item.get('control_mismatches'))}</td>"
            f"<td>{_as_int(item.get('defect_deltas'))}</td>"
            f"<td>{_as_int(item.get('worse_deltas'))}</td>"
            f"<td>{_as_int(item.get('anomalous_points'))}</td>"
            f"<td>{_as_int(item.get('otadata_suspicious'))}</td>"
            "</tr>"
        )
    return (
        "<section class='card'>"
        "<p class='eyebrow'>matrix // comparative intelligence</p>"
        "<h2>Matrix Dashboard</h2>"
        "<div class='table-wrap'><table><thead><tr>"
        "<th>Matrix JSON</th><th>Cases</th><th>Clusters</th><th>Control mismatches</th>"
        "<th>Defect deltas</th><th>Worse deltas</th><th>Anomalous points</th><th>OtaData suspicious</th>"
        "</tr></thead><tbody>"
        f"{''.join(rows)}"
        "</tbody></table></div>"
        "</section>"
    )


def render_comparison(summaries: List[Dict[str, Any]]) -> str:
    if len(summaries) != 2:
        return ""
    a, b = summaries
    delta = b["bricks"] - a["bricks"]
    direction = "fewer" if delta < 0 else "more"
    return (
        "<section class='card'>"
        "<p class='eyebrow'>diff // campaign comparison</p>"
        "<h2>Two-Report Comparison</h2>"
        "<div class='table-wrap'><table><thead><tr><th>Report</th>"
        "<th>Main-runtime bricks / injected points</th>"
        "<th>Main-runtime brick rate</th><th>Verdict</th></tr></thead><tbody>"
        f"<tr><td>{html.escape(a['profile'])}</td><td>{a['bricks']}/{a['total']}</td><td>{a['brick_rate']:.1f}%</td><td>{html.escape(a['verdict'])}</td></tr>"
        f"<tr><td>{html.escape(b['profile'])}</td><td>{b['bricks']}/{b['total']}</td><td>{b['brick_rate']:.1f}%</td><td>{html.escape(b['verdict'])}</td></tr>"
        "</tbody></table></div>"
        f"<p class='note'>Delta: {delta:+d} bricks ({direction} than first report).</p>"
        "</section>"
    )


def build_arg_parser(prog: Optional[str] = None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Render HTML summary for audit/self-test JSON reports",
        allow_abbrev=False,
    )
    parser.add_argument("--input", action="append", required=True, help="Input JSON file (repeatable)")
    parser.add_argument("--output", required=True, help="Output HTML path")
    parser.add_argument("--clause-map", type=Path, help="Replace the clause mapping in each audit.")
    return parser


def main(argv: Optional[List[str]] = None, prog: Optional[str] = None) -> int:
    parser = build_arg_parser(prog=prog)
    from clause_mapping import load_mapping

    args = parser.parse_args(argv)
    mapping = None
    if args.clause_map:
        if args.clause_map.resolve() == Path(args.output).resolve():
            parser.error("--output must be distinct from --clause-map")
        try:
            mapping = load_mapping(args.clause_map)
        except (OSError, ValueError) as exc:
            parser.exit(2, f"{parser.prog}: error: {exc}\n")

    paths = [Path(p) for p in args.input]
    out = Path(args.output)
    loaded: List[Tuple[Path, Any]] = []
    for path in paths:
        try:
            payload = load_json(path)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            parser.exit(2, f"{parser.prog}: {exc}\n")
        kind = classify_payload(payload)
        if kind in {"audit", "runtime"} and not (
            isinstance(payload, dict) and payload.get("initial_states")
        ):
            from profile_loader import InputDigestError
            try:
                from report_formats import saved_run

                run = saved_run(payload, path, Path.cwd())
                loaded.append((run.source_path or path, {**run.data, "profile": run.name}))
                continue
            except InputDigestError as exc:
                parser.exit(2, f"{parser.prog}: {exc}\n")
            except Exception:
                pass
        loaded.append((path, payload))
    write_html(loaded, out, mapping)
    print(out)
    return 0


def runtime_payload(rows, name, profile=None):
    if isinstance(rows, dict) and "results" in rows:
        rows = rows["results"]
    rows = rows if isinstance(rows, list) else [rows]
    rows = [{**row, "is_control": row.get("is_control", row.get("fault_type") == "control" or row.get("fault_at") == -1)}
            for row in rows]
    profile = profile or {}
    phase2 = (profile.get("fault_sweep") or {}).get("phase2_fault") or {}
    if phase2.get("pairs"):
        for row in rows:
            if row.get("phase2_fault") or str(row.get("fault_type")).split(":")[0] == "p2":
                row.setdefault("phase2_selection", "pairs")
    expect = profile.get("expect") or {}
    summary = summarize_runtime_sweep(
        rows, expected_control_points=sum(bool(r.get("is_control")) for r in rows),
        expected_outcome_override=expect.get("control_outcome"),
        calibration_point_coverage={"first_cut_states": profile["first_cut_states"]}
        if profile.get("first_cut_states") else None,
    )
    return {"profile": name, "expect": expect, "runtime_sweep_results": rows, "summary": {"runtime_sweep": summary}}


def write_html(inputs, out, mapping=None):
    cards: List[str] = []
    audit_summaries: List[Dict[str, Any]] = []
    matrix_summaries: List[Dict[str, Any]] = []

    for path, payload in inputs:
        kind = classify_payload(payload)
        if kind == "runtime":
            payload = runtime_payload(payload, path.stem)
            kind = "audit"
        if kind == "audit":
            summary = payload.get("summary") or {}
            if "runtime_sweep_results" in payload:
                sweep = summary.get("runtime_sweep")
                if sweep is None:
                    sweep = runtime_payload(payload["runtime_sweep_results"], path.stem, payload)["summary"]["runtime_sweep"]
                elif "point_counts" not in sweep:
                    sweep = {**sweep, "point_counts": ReportRun(payload, path.stem).counts}
                payload = {**payload, "summary": {**summary, "runtime_sweep": sweep}}
            card, summary = render_audit_card(path, payload, mapping)
            cards.append(card)
            audit_summaries.append(summary)
        elif kind == "self_test":
            cards.append(render_self_test_card(path, payload))
        elif kind == "matrix":
            cards.append(render_matrix_card(path, payload))
            matrix_summaries.append(extract_matrix_summary(path, payload))
        else:
            cards.append(
                "<section class='card'><h2>Unsupported JSON</h2>"
                f"<p class='path'>{html.escape(str(path))}</p>"
                "<p>Could not classify this payload.</p></section>"
            )

    comparison = render_comparison(audit_summaries)
    matrix_comparison = render_matrix_comparison(matrix_summaries)

    html_doc = """<!doctype html>
<html lang='en'>
<head>
<meta charset='utf-8'>
<meta name='viewport' content='width=device-width,initial-scale=1'>
<meta name='color-scheme' content='dark'>
<title>Tardigrade // Fault Campaign</title>
<style>
:root {
  --void: #03070a;
  --panel: #091117;
  --panel-2: #0d1820;
  --ink: #e7f6f2;
  --muted: #809a99;
  --line: #1b3438;
  --safe: #37f6a0;
  --signal: #20d7ff;
  --alert: #ff4d6d;
  --warn: #ffd166;
}
* { box-sizing: border-box; }
html { background: var(--void); }
body {
  margin: 0;
  min-height: 100vh;
  font-family: Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
  background:
    linear-gradient(rgba(55,246,160,.025) 1px, transparent 1px),
    linear-gradient(90deg, rgba(55,246,160,.025) 1px, transparent 1px),
    radial-gradient(circle at 78% -8%, rgba(32,215,255,.13), transparent 31rem),
    radial-gradient(circle at 4% 14%, rgba(55,246,160,.08), transparent 24rem),
    var(--void);
  background-size: 34px 34px, 34px 34px, auto, auto, auto;
  color: var(--ink);
  letter-spacing: .01em;
}
body::before {
  content: "";
  position: fixed;
  inset: 0;
  pointer-events: none;
  z-index: 10;
  opacity: .16;
  background: repeating-linear-gradient(0deg, transparent 0 3px, rgba(0,0,0,.28) 4px);
}
main {
  position: relative;
  max-width: 1320px;
  margin: 0 auto;
  padding: 28px 22px 64px;
}
.masthead {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 24px;
  padding: 42px 2px 28px;
  border-bottom: 1px solid var(--line);
  margin-bottom: 22px;
}
.brand-lockup { display: flex; align-items: center; gap: 18px; }
.mark {
  position: relative;
  width: 54px;
  height: 54px;
  border: 1px solid var(--safe);
  background: rgba(55,246,160,.04);
  box-shadow: inset 0 0 18px rgba(55,246,160,.09), 0 0 22px rgba(55,246,160,.07);
  clip-path: polygon(14% 0, 100% 0, 100% 86%, 86% 100%, 0 100%, 0 14%);
}
.mark::before, .mark::after { content: ""; position: absolute; background: var(--safe); }
.mark::before { width: 26px; height: 2px; left: 13px; top: 26px; box-shadow: 0 -9px 0 -0.5px var(--safe), 0 9px 0 -0.5px var(--safe); }
.mark::after { height: 26px; width: 2px; top: 13px; left: 26px; box-shadow: -9px 0 0 -0.5px var(--safe), 9px 0 0 -0.5px var(--safe); }
h1 { margin: 0; font-size: clamp(30px, 5vw, 54px); line-height: .9; letter-spacing: -.055em; text-transform: uppercase; }
.deck { margin: 9px 0 0; color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; text-transform: uppercase; letter-spacing: .16em; }
.system-state { display: flex; align-items: center; gap: 9px; color: var(--safe); font: 700 11px/1 ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .14em; text-transform: uppercase; white-space: nowrap; }
.system-state i { width: 7px; height: 7px; background: var(--safe); border-radius: 50%; box-shadow: 0 0 10px var(--safe); animation: pulse 2s ease-in-out infinite; }
@keyframes pulse { 50% { opacity: .35; } }
.card {
  position: relative;
  overflow: hidden;
  background: linear-gradient(145deg, rgba(13,24,32,.96), rgba(6,13,18,.98));
  border: 1px solid var(--line);
  border-radius: 2px;
  padding: clamp(18px, 3vw, 28px);
  margin: 0 0 18px;
  box-shadow: 0 18px 50px rgba(0,0,0,.24);
}
.card::before { content: ""; position: absolute; width: 44px; height: 2px; top: -1px; left: 24px; background: var(--signal); box-shadow: 0 0 10px var(--signal); }
.audit-card.status-pass::before { background: var(--safe); box-shadow: 0 0 10px var(--safe); }
.audit-card.status-fail::before { background: var(--alert); box-shadow: 0 0 10px var(--alert); }
.card-header { display: flex; align-items: flex-start; justify-content: space-between; gap: 20px; margin-bottom: 22px; }
h2 { margin: 0; font-size: clamp(20px, 3vw, 30px); line-height: 1.15; letter-spacing: -.025em; overflow-wrap: anywhere; }
h3 { margin: 28px 0 10px; color: var(--ink); font-size: 13px; text-transform: uppercase; letter-spacing: .11em; }
.eyebrow { margin: 0 0 8px; color: var(--signal); font: 700 10px/1.2 ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .16em; text-transform: uppercase; }
.path { margin: 8px 0 0; color: var(--muted); font: 11px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; overflow-wrap: anywhere; }
.path span { color: #b9ceca; text-transform: uppercase; }
.verdict-sigil { flex: 0 0 auto; padding: 9px 11px; border: 1px solid currentColor; color: var(--warn); background: rgba(255,209,102,.04); font: 800 11px/1 ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .12em; text-transform: uppercase; clip-path: polygon(7px 0, 100% 0, 100% calc(100% - 7px), calc(100% - 7px) 100%, 0 100%, 0 7px); }
.status-pass .verdict-sigil, .metric.status-pass span { color: var(--safe); }
.status-fail .verdict-sigil, .metric.status-fail span { color: var(--alert); }
.status-warn .verdict-sigil, .metric.status-warn span { color: var(--warn); }
.metrics {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
  gap: 1px;
  margin: 0 0 24px;
  background: var(--line);
  border: 1px solid var(--line);
}
.metric {
  min-height: 94px;
  padding: 15px 16px 13px;
  background: rgba(6,13,18,.92);
}
.metrics b { display: block; margin-bottom: 10px; color: var(--muted); font: 700 9px/1 ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .14em; text-transform: uppercase; }
.metrics span { display: block; font-size: clamp(18px, 2.3vw, 27px); font-weight: 700; letter-spacing: -.035em; overflow-wrap: anywhere; }
.metrics small { display: block; margin-top: 6px; color: #627a79; font: 10px/1.25 ui-monospace, SFMono-Regular, Menlo, monospace; text-transform: uppercase; }
.metric-primary { background: linear-gradient(145deg, rgba(55,246,160,.07), rgba(6,13,18,.92)); }
.metric-primary.status-fail { background: linear-gradient(145deg, rgba(255,77,109,.09), rgba(6,13,18,.92)); }
.metric-primary span { color: var(--safe); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; text-transform: uppercase; }
.metric-primary.status-fail span { color: var(--alert); }
.outcome-span { font-size: 16px !important; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; text-transform: uppercase; }
.outcome-span em { color: var(--signal); font-style: normal; }
.telemetry-heading { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 8px; color: var(--muted); font: 700 10px/1 ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .14em; text-transform: uppercase; }
.telemetry-heading code { color: var(--signal); font-size: 10px; }
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(11px, 1fr));
  gap: 3px;
  min-height: 34px;
  border: 1px solid var(--line);
  padding: 9px;
  background: #050b0f;
}
.cell { width: 100%; min-height: 14px; background: var(--cell-color); opacity: .8; box-shadow: inset 0 0 0 1px rgba(255,255,255,.04); transition: opacity .15s, transform .15s, box-shadow .15s; }
.cell:hover { position: relative; z-index: 2; opacity: 1; transform: scale(1.55); box-shadow: 0 0 10px var(--cell-color); }
.cell-alert { animation: alert-ping 2.8s ease-in-out infinite; }
@keyframes alert-ping { 50% { opacity: .48; } }
.legend { display: flex; gap: 16px; margin-top: 9px; color: var(--muted); font: 10px/1 ui-monospace, SFMono-Regular, Menlo, monospace; text-transform: uppercase; flex-wrap: wrap; }
.legend i { display: inline-block; width: 7px; height: 7px; margin-right: 6px; vertical-align: 1px; }
.key-safe { background: var(--safe); box-shadow: 0 0 7px rgba(55,246,160,.55); }
.key-alert { background: var(--alert); box-shadow: 0 0 7px rgba(255,77,109,.55); }
.key-idle { background: #52606d; }
.table-wrap { overflow-x: auto; border: 1px solid var(--line); }
table { width: 100%; min-width: 640px; border-collapse: collapse; }
th, td { padding: 10px 12px; border-bottom: 1px solid var(--line); text-align: left; font-size: 12px; }
th { background: #071016; color: var(--muted); font: 700 9px/1 ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .1em; text-transform: uppercase; }
td { color: #bfd2ce; }
tbody tr:last-child td { border-bottom: 0; }
tbody tr:hover td { background: rgba(32,215,255,.035); color: var(--ink); }
tr.ok td:first-child { border-left: 2px solid var(--safe); }
tr.bad td:first-child { border-left: 2px solid var(--alert); }
code { color: #99e8f7; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.note { color: var(--muted); font: 11px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; margin: 10px 0 0; }
.empty-state { color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.footer { display: flex; justify-content: space-between; gap: 16px; padding: 14px 2px 0; color: #58706f; font: 9px/1.3 ui-monospace, SFMono-Regular, Menlo, monospace; letter-spacing: .1em; text-transform: uppercase; }
@media (max-width: 680px) {
  main { padding: 14px 12px 42px; }
  .masthead { align-items: flex-start; padding-top: 26px; }
  .system-state { display: none; }
  .mark { width: 44px; height: 44px; }
  .mark::before { left: 8px; top: 21px; }
  .mark::after { top: 8px; left: 21px; }
  .card-header { display: block; }
  .verdict-sigil { display: inline-block; margin-top: 14px; }
  .metrics { grid-template-columns: repeat(2, 1fr); }
  .metric { min-height: 84px; padding: 13px; }
  .grid { grid-template-columns: repeat(auto-fill, minmax(9px, 1fr)); }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { animation: none !important; transition: none !important; }
}
</style>
</head>
<body>
<main>
<header class='masthead'>
  <div class='brand-lockup'>
    <div class='mark' aria-hidden='true'></div>
    <div><h1>Tardigrade</h1><p class='deck'>adversarial OTA resilience // campaign report</p></div>
  </div>
  <div class='system-state'><i></i>analysis complete</div>
</header>
""" + comparison + """\n""" + matrix_comparison + """\n""" + "\n".join(cards) + """
<footer class='footer'><span>trace replay engine</span><span>trust nothing // verify recovery</span></footer>
</main>
</body>
</html>
"""

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html_doc, encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())

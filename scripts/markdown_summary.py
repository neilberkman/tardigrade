# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Render a concise Markdown summary table across multiple Tardigrade reports."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from chain_corpus import count_approximate_records  # noqa: E402
from verdicts import verdict_summary_fields  # noqa: E402


def _is_audit_report(data: Any) -> bool:
    if not isinstance(data, Mapping):
        return False
    return isinstance(data.get("verdict"), str) and (
        isinstance(data.get("summary"), Mapping) or isinstance(data.get("profile"), str)
    )


def discover_report_files(inputs: Sequence[Path]) -> List[Path]:
    """Resolve input files and directories into sorted audit report JSON paths."""
    found: List[Path] = []
    seen = set()
    for raw in inputs:
        path = Path(raw).expanduser().resolve()
        if path.is_file():
            if path not in seen:
                seen.add(path)
                found.append(path)
            continue
        if path.is_dir():
            for candidate in sorted(path.rglob("*.json")):
                if candidate in seen or not candidate.is_file():
                    continue
                if candidate.name.endswith(".read_fault_summary.json"):
                    continue
                try:
                    payload = json.loads(candidate.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if _is_audit_report(payload):
                    seen.add(candidate)
                    found.append(candidate)
            continue
        raise FileNotFoundError("report input not found: {}".format(raw))
    return found


def _extract_int(container: Mapping[str, Any], *keys: str, default: int = 0) -> int:
    for key in keys:
        val = container.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            return val
    return default


def _format_corpus_cell(summary: Mapping[str, Any]) -> str:
    corpus = summary.get("chain_corpus")
    if not isinstance(corpus, Mapping):
        rs = summary.get("runtime_sweep")
        if isinstance(rs, Mapping):
            rss = rs.get("recovery_state_search")
            if isinstance(rss, Mapping) and isinstance(rss.get("corpus"), Mapping):
                corpus = rss["corpus"]
    if not isinstance(corpus, Mapping):
        return "-"
    avail = _extract_int(corpus, "entries_available")
    replayed = _extract_int(corpus, "entries_replayed")
    approx = (
        _extract_int(corpus, "entries_approximate")
        if "entries_approximate" in corpus
        else count_approximate_records(corpus.get("records") or ())
    )
    not_found = _extract_int(corpus, "entries_not_found")
    deferred = _extract_int(corpus, "entries_deferred")
    parts = [f"{replayed}/{avail}"]
    if approx:
        parts.append(f"approx={approx}")
    if not_found:
        parts.append(f"not_found={not_found}")
    if deferred:
        parts.append(f"deferred={deferred}")
    if corpus.get("policy_failure"):
        parts.append("policy_fail")
    return " ".join(parts)


def summarize_report_row(
    path: Path, data: Mapping[str, Any], *, base_dir: Optional[Path] = None
) -> Dict[str, Any]:
    """Extract normalized summary metrics for one audit report."""
    summary = data.get("summary")
    summary_map = summary if isinstance(summary, Mapping) else {}
    rs = summary_map.get("runtime_sweep")
    rs_map = rs if isinstance(rs, Mapping) else {}

    raw_verdict = data.get("verdict")
    computed = verdict_summary_fields(raw_verdict, sweep_summary=rs_map or None)
    verdict_status = summary_map.get("verdict_status", computed["verdict_status"])
    if verdict_status == "pass":
        # A stale pass cannot validate malformed verdict text.
        verdict_status = computed["verdict_status"]
    elif verdict_status not in ("fail", "error"):
        verdict_status = "error"
    verdict = str(raw_verdict or "UNKNOWN").strip()
    has_warnings = (
        bool(summary_map["has_warnings"])
        if isinstance(summary_map.get("has_warnings"), bool)
        else bool(computed["has_warnings"])
    )

    profile = str(data.get("profile") or path.stem)
    report_label = path.name
    if base_dir is not None:
        try:
            report_label = str(path.relative_to(base_dir))
        except ValueError:
            report_label = path.name

    # Cut / state counts.
    evaluated = 0
    requested = 0
    kind_label = "campaign"
    rss = rs_map.get("recovery_state_search")
    if isinstance(rss, Mapping):
        kind_label = "state-search"
        evaluated = _extract_int(rss, "states_booted") + _extract_int(rss, "states_reused")
        requested = _extract_int(rss, "states_computed", default=evaluated)
    elif isinstance(rs_map.get("point_counts"), Mapping):
        totals = rs_map["point_counts"].get("totals")
        if isinstance(totals, Mapping):
            evaluated = _extract_int(totals, "evaluated")
            requested = _extract_int(totals, "requested", default=evaluated)
    elif rs_map:
        evaluated = _extract_int(rs_map, "injected_fault_points", "total_fault_points")
        requested = _extract_int(rs_map, "requested_fault_points", default=evaluated)
    elif isinstance(summary_map.get("per_component"), Mapping):
        kind_label = "multi-component"
        for comp in summary_map["per_component"].values():
            if isinstance(comp, Mapping):
                evaluated += _extract_int(comp, "injected_fault_points", "total_fault_points")
                requested += _extract_int(comp, "requested_fault_points", "total_fault_points")

    # Findings: total / known / unclassified.
    if rs_map:
        issues = _extract_int(rs_map, "issue_points", "bricks")
        unclassified = _extract_int(
            summary_map,
            "unclassified_findings",
            default=_extract_int(rs_map, "unclassified_findings", default=issues),
        )
    elif isinstance(summary_map.get("per_component"), Mapping):
        issues = sum(
            _extract_int(comp, "issue_points", "bricks")
            for comp in summary_map["per_component"].values()
            if isinstance(comp, Mapping)
        )
        unclassified = _extract_int(
            summary_map, "unclassified_findings", default=issues
        )
    else:
        agg = data.get("security_aggregate")
        issues = _extract_int(agg, "issue_points") if isinstance(agg, Mapping) else 0
        unclassified = _extract_int(summary_map, "unclassified_findings", default=issues)
    known = max(0, issues - unclassified)

    return {
        "report": report_label,
        "profile": profile,
        "kind": kind_label,
        "verdict": verdict,
        "verdict_status": verdict_status,
        "has_warnings": has_warnings,
        "evaluated": evaluated,
        "requested": requested,
        "issues": issues,
        "known_findings": known,
        "unclassified_findings": unclassified,
        "corpus": _format_corpus_cell(summary_map),
    }


def _md_escape(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def render_markdown_summary(rows: Sequence[Mapping[str, Any]]) -> str:
    """Render normalized report rows into a concise Markdown summary table."""
    total = len(rows)
    passed = sum(1 for r in rows if r.get("verdict_status") == "pass")
    failed = sum(1 for r in rows if r.get("verdict_status") == "fail")
    errored = sum(1 for r in rows if r.get("verdict_status") == "error")
    warned = sum(1 for r in rows if r.get("has_warnings"))
    total_eval = sum(int(r.get("evaluated", 0) or 0) for r in rows)
    total_req = sum(int(r.get("requested", 0) or 0) for r in rows)
    total_issues = sum(int(r.get("issues", 0) or 0) for r in rows)
    total_known = sum(int(r.get("known_findings", 0) or 0) for r in rows)
    total_unclass = sum(int(r.get("unclassified_findings", 0) or 0) for r in rows)

    lines = [
        "## Tardigrade Audit Summary",
        "",
        (
            f"**Reports:** {total} ({passed} passed, {failed} failed, {errored} error"
            + (f", {warned} with warnings" if warned else "")
            + f") | **Evaluated:** {total_eval}/{total_req} | "
            + f"**Findings:** {total_issues} ({total_known} known, {total_unclass} unclassified)"
        ),
        "",
        "| Report | Profile | Kind | Status | Evaluated / Requested | Findings (Known / Unclassified) | Corpus | Warnings | Verdict |",
        "| --- | --- | --- | --- | ---: | ---: | --- | --- | --- |",
    ]
    for row in rows:
        status_token = str(row.get("verdict_status") or "fail").upper()
        findings_cell = (
            f"{row['issues']} ({row['known_findings']} / {row['unclassified_findings']})"
        )
        warn_cell = "yes" if row.get("has_warnings") else "no"
        lines.append(
            "| {report} | {profile} | {kind} | {status} | {ev} / {req} | {findings} | {corpus} | {warn} | {verdict} |".format(
                report=_md_escape(row["report"]),
                profile=_md_escape(row["profile"]),
                kind=_md_escape(row["kind"]),
                status=_md_escape(status_token),
                ev=int(row["evaluated"]),
                req=int(row["requested"]),
                findings=findings_cell,
                corpus=_md_escape(row["corpus"]),
                warn=warn_cell,
                verdict=_md_escape(row["verdict"]),
            )
        )
    lines.append("")
    return "\n".join(lines)


def build_markdown_summary(
    inputs: Sequence[Path],
) -> Tuple[str, List[Dict[str, Any]], bool]:
    """Load reports from *inputs*, returning ``(markdown, rows, any_failed)``."""
    report_paths = discover_report_files(inputs)
    if not report_paths:
        raise ValueError("no audit report JSON files found in the given inputs")
    base_dir = (
        Path(inputs[0]).expanduser().resolve()
        if len(inputs) == 1 and Path(inputs[0]).expanduser().is_dir()
        else None
    )
    rows: List[Dict[str, Any]] = []
    any_failed = False
    for path in report_paths:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            any_failed = True
            rows.append({
                "report": path.name,
                "profile": path.stem,
                "kind": "invalid",
                "verdict": f"ERROR \u2014 failed to read report: {exc}",
                "verdict_status": "error",
                "has_warnings": False,
                "evaluated": 0,
                "requested": 0,
                "issues": 0,
                "known_findings": 0,
                "unclassified_findings": 0,
                "corpus": "-",
            })
            continue
        row = summarize_report_row(path, data, base_dir=base_dir)
        if row["verdict_status"] != "pass":
            any_failed = True
        rows.append(row)
    return render_markdown_summary(rows), rows, any_failed


def build_arg_parser(prog: Optional[str] = None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Render a Markdown summary table across Tardigrade audit reports.",
        allow_abbrev=False,
    )
    parser.add_argument("paths", nargs="*", type=Path, help="report files or directories")
    parser.add_argument("--input", dest="inputs", action="append", default=[], type=Path,
                        help="report file or directory (repeatable)")
    parser.add_argument("--output", type=Path, default=None, help="optional Markdown output path")
    parser.add_argument(
        "--fail-on-error",
        action="store_true",
        help="exit non-zero if any report failed or errored",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None, prog: Optional[str] = None) -> int:
    parser = build_arg_parser(prog=prog)
    args = parser.parse_args(argv)
    all_inputs = list(args.paths) + list(args.inputs)
    if not all_inputs:
        parser.error("at least one report file or directory is required")
    try:
        markdown, _rows, any_failed = build_markdown_summary(all_inputs)
    except (FileNotFoundError, OSError, ValueError) as exc:
        print(f"{parser.prog}: error: {exc}", file=sys.stderr)
        return 2
    if args.output is not None:
        out_path = args.output.expanduser().resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(markdown, encoding="utf-8")
    else:
        sys.stdout.write(markdown)
    if args.fail_on_error and any_failed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

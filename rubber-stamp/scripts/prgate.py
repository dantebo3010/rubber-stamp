#!/usr/bin/env python3
"""Rubber Stamp (prgate): Stop rubber-stamping bloated PR diffs."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

# Ensure sibling engine package resolves when executed directly as a script
_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from engine import __version__
from engine.comprehension_quizzer import generate_comprehension_quiz, verify_quiz_answers
from engine.diff_slicer import parse_unified_diff, run_git_diff, summarize_metrics
from engine.html_dossier import render_html_dossier
from engine.models import HunkCategory, PrGateReport, SEVERITY_ORDER, SlopSeverity
from engine.slop_smell_detector import DEFAULT_CONFIG, detect_slop_and_risks

FAIL_ON_MAP: Dict[str, SlopSeverity] = {
    "slop": SlopSeverity.SLOP,
    "untested_core": SlopSeverity.UNTESTED_CORE,
    "high_risk": SlopSeverity.HIGH_RISK,
}

QUIPS = {
    "HIGH_RISK": "That 'LGTM' button is filing for emotional distress. Read the red hunks first.",
    "UNTESTED_CORE": "Bold strategy shipping risky core logic with zero tests. Let's pause the victory lap.",
    "SLOP": "Noise alert: this diff brought emotional support comments and side-quest churn.",
    "CLEAN": "Small, focused, and actually tested. Someone respected their reviewer today.",
}


def _load_issue_text(raw: Optional[str]) -> str:
    if not raw:
        return ""
    candidate = Path(raw)
    if len(raw) < 260 and candidate.exists() and candidate.is_file():
        return candidate.read_text(encoding="utf-8", errors="replace")
    return raw


def _load_config(path_str: Optional[str]) -> Dict[str, object]:
    cfg = dict(DEFAULT_CONFIG)
    if not path_str:
        return cfg
    p = Path(path_str)
    if not p.exists():
        raise FileNotFoundError(f"Config file not found: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Config file must contain a JSON object.")
    cfg.update(data)
    return cfg


def _format_text_report(report: PrGateReport) -> str:
    lines: List[str] = []
    lines.append(f"=== Rubber Stamp (prgate v{report.version}) ===")
    lines.append(f"Source:  {report.source}")
    lines.append(f"Verdict: {report.verdict}  |  Highest severity: {report.highest_severity}")
    lines.append(f"Note:    {report.quip}")
    lines.append("")
    collapsed = max(0, report.raw_churn - report.behavioral_churn)
    lines.append(
        f"Churn:   {report.raw_churn} raw (+{report.raw_added}/-{report.raw_removed})  ->  "
        f"{report.behavioral_churn} behavioral core ({report.signal_ratio:.0%} signal, "
        f"{collapsed} non-core lines)"
    )
    lines.append(f"Load:    {report.cognitive_load_score}/100 cognitive load score")
    cats = ", ".join(f"{k}={v}" for k, v in report.category_counts.items() if v > 0)
    lines.append(f"Hunks:   {cats or 'none'}")
    if report.issue_keywords:
        lines.append(f"Issue:   {', '.join(report.issue_keywords[:12])}")
    lines.append("")

    # Collapsed noise summary
    noise_files = [
        f"{f.path} ({h.category.value}, +{h.added_lines}/-{h.removed_lines})"
        for f in report.files
        for h in f.hunks
        if h.category in (HunkCategory.COSMETIC_NOISE, HunkCategory.DOCS_COMMENTS, HunkCategory.CONFIG_OR_DEPS)
    ]
    if noise_files:
        lines.append(f"Collapsed Non-Core Hunks ({len(noise_files)}):")
        for entry in noise_files[:10]:
            lines.append(f"  [collapsed] {entry}")
        if len(noise_files) > 10:
            lines.append(f"  ... and {len(noise_files) - 10} more")
        lines.append("")

    # Top behavioral hunks
    core_hunks = [
        (f.path, h)
        for f in report.files
        for h in f.hunks
        if h.category == HunkCategory.BEHAVIORAL_CORE
    ]
    core_hunks.sort(key=lambda pair: (-pair[1].risk_score, pair[0], pair[1].primary_line))
    if core_hunks:
        lines.append(f"Behavioral Core Hunks ({len(core_hunks)}):")
        for fpath, h in core_hunks[:8]:
            reasons = "; ".join(h.risk_reasons[:3])
            lines.append(
                f"  [risk {h.risk_score:>3}] {fpath}:{h.primary_line} "
                f"(+{h.behavioral_added}/-{h.behavioral_removed} core) -- {reasons}"
            )
        lines.append("")

    # Findings
    if report.findings:
        lines.append(f"Forensics Flags ({len(report.findings)}):")
        for item in report.findings:
            lines.append(
                f"  [{item.severity.value}] {item.rule_id} {item.file_path}:{item.line} -- {item.title}"
            )
            lines.append(f"      {item.message}")
            lines.append(f"      Evidence: {item.evidence}")
            lines.append(f"      Fix:      {item.remediation}")
    else:
        lines.append("Forensics Flags (0): None. Clean pass.")

    if report.quiz_questions:
        lines.append("")
        lines.append(f"Comprehension Quiz ({len(report.quiz_questions)} grounded questions):")
        for q in report.quiz_questions:
            lines.append(f"  {q.qid} [{q.file_path}:{q.line}] {q.prompt}")
            for snippet_line in q.code_snippet.splitlines():
                lines.append(f"      {snippet_line}")
            for letter, text in q.options.items():
                lines.append(f"      {letter}) {text}")
            lines.append(f"      (digest: sha256:{q.answer_sha256[:12]}...)")

    if report.notes:
        lines.append("")
        for note in report.notes:
            lines.append(f"INFO: {note}")

    lines.append("")
    lines.append(f"Exit code: {report.exit_code}")
    return "\n".join(lines)


def _format_markdown_report(report: PrGateReport) -> str:
    lines: List[str] = []
    lines.append(f"## Rubber Stamp Report (`prgate v{report.version}`)")
    lines.append("")
    lines.append(f"- **Source:** `{report.source}`")
    lines.append(f"- **Verdict:** **{report.verdict}** (highest severity: `{report.highest_severity}`)")
    lines.append(f"- **Churn:** `{report.raw_churn}` raw (`+{report.raw_added}` / `-{report.raw_removed}`) vs `{report.behavioral_churn}` behavioral core (`{report.signal_ratio:.0%}` signal)")
    lines.append(f"- **Cognitive load:** `{report.cognitive_load_score}/100`")
    lines.append("")
    if report.findings:
        lines.append("| Severity | Rule | Location | Issue | Fix |")
        lines.append("|---|---|---|---|---|")
        for f in report.findings:
            lines.append(
                f"| `{f.severity.value}` | `{f.rule_id}` | `{f.file_path}:{f.line}` | {f.title} | {f.remediation} |"
            )
    else:
        lines.append("No slop smells or weakened guards found.")
    if report.quiz_questions:
        lines.append("")
        lines.append("### Comprehension Gate Questions")
        for q in report.quiz_questions:
            lines.append(f"**{q.qid}** (`{q.file_path}:{q.line}`): {q.prompt}")
            lines.append("```diff")
            lines.append(q.code_snippet)
            lines.append("```")
            for letter, text in q.options.items():
                lines.append(f"- **{letter}:** {text}")
            lines.append("")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prgate",
        description=(
            "Rubber Stamp (prgate): slice noisy PR diffs down to behavioral hunks, "
            "flag agent slop and weakened guards, and force a 3-question comprehension receipt."
        ),
    )
    source_group = parser.add_mutually_exclusive_group()
    source_group.add_argument(
        "--diff",
        metavar="FILE",
        help="Path to a unified git diff/patch file (or '-' for stdin).",
    )
    source_group.add_argument(
        "--range",
        dest="diff_range",
        metavar="BASE..HEAD",
        help="Run git diff against a revision range (for example main..HEAD).",
    )
    parser.add_argument(
        "--issue-text",
        metavar="TEXT_OR_FILE",
        help="Inline issue text or path to a file describing the intended PR scope.",
    )
    parser.add_argument(
        "--generate-quiz",
        metavar="FILE",
        help="Write a 3-question SHA-256 salted comprehension quiz JSON to FILE.",
    )
    parser.add_argument(
        "--verify-answers",
        metavar="FILE",
        help="Grade submitted answers JSON against quiz digests and emit COMPREHENSION_RECEIPT.json.",
    )
    parser.add_argument(
        "--config",
        metavar="FILE",
        help="Path to a JSON config overriding thresholds and quiz settings.",
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        help="Write the formatted report (or receipt JSON with --verify-answers) to FILE.",
    )
    parser.add_argument(
        "--html",
        metavar="FILE",
        help="Write an offline dark-mode HTML PR Triage & Quiz Gate Dossier to FILE.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output format for stdout / --output (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("slop", "untested_core", "high_risk"),
        help="Exit non-zero (1) when any finding meets or exceeds this severity threshold.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Analyze and preview output without writing any files.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print diagnostic parsing and threshold details to stderr.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"Rubber Stamp (prgate) {__version__}",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if not args.diff and not args.diff_range:
        parser.error("Provide either --diff FILE (or '-') or --range BASE..HEAD.")

    try:
        config = _load_config(args.config)
    except Exception as exc:
        print(f"Error loading config: {exc}", file=sys.stderr)
        return 2

    if args.verbose:
        print(f"[prgate] Loaded config: {json.dumps(config, sort_keys=True)}", file=sys.stderr)

    # Read diff input
    try:
        if args.diff:
            if args.diff == "-":
                diff_text = sys.stdin.read()
                source_label = "stdin"
            else:
                diff_path = Path(args.diff)
                if not diff_path.exists():
                    print(f"Error: diff file not found: {diff_path}", file=sys.stderr)
                    return 2
                diff_text = diff_path.read_text(encoding="utf-8", errors="replace")
                source_label = str(diff_path)
        else:
            diff_text = run_git_diff(args.diff_range)
            source_label = f"git diff {args.diff_range}"
    except Exception as exc:
        print(f"Error reading diff: {exc}", file=sys.stderr)
        return 2

    issue_text = _load_issue_text(args.issue_text)
    if args.verbose:
        print(f"[prgate] Source: {source_label} ({len(diff_text)} bytes)", file=sys.stderr)

    files = parse_unified_diff(diff_text)
    metrics = summarize_metrics(files)
    findings, issue_keywords = detect_slop_and_risks(files, issue_text=issue_text, config=config)

    if args.verbose:
        print(
            f"[prgate] Parsed {len(files)} file(s), "
            f"raw churn={metrics['raw_churn']}, behavioral={metrics['behavioral_churn']}, "
            f"findings={len(findings)}",
            file=sys.stderr,
        )
        if issue_keywords:
            print(f"[prgate] Issue keywords: {', '.join(issue_keywords)}", file=sys.stderr)

    if findings:
        highest_enum = max((f.severity for f in findings), key=lambda s: SEVERITY_ORDER[s])
        highest = highest_enum.value
        quip = QUIPS.get(highest, QUIPS["SLOP"])
    else:
        highest_enum = SlopSeverity.INFO
        highest = "NONE"
        quip = QUIPS["CLEAN"]

    fail_exit = 0
    if args.fail_on:
        thresh = FAIL_ON_MAP[args.fail_on]
        if findings and SEVERITY_ORDER[highest_enum] >= SEVERITY_ORDER[thresh]:
            fail_exit = 1

    if highest_enum == SlopSeverity.HIGH_RISK:
        verdict = "BLOCKED"
    elif highest_enum in (SlopSeverity.UNTESTED_CORE, SlopSeverity.SLOP):
        verdict = "WARN" if fail_exit == 0 else "BLOCKED"
    else:
        verdict = "PASSED"

    # Quiz generation / verification
    quiz_n = int(config.get("quiz_questions", 3))
    quiz_pass = int(config.get("quiz_pass_score", quiz_n))
    quiz_questions = generate_comprehension_quiz(files, num_questions=quiz_n) if (args.generate_quiz or args.verify_answers or args.html) else []

    notes: List[str] = []
    if args.generate_quiz:
        quiz_payload = {
            "schema": "rubber-stamp.comprehension-quiz.v1",
            "version": __version__,
            "source": source_label,
            "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "required_score": min(len(quiz_questions), quiz_pass),
            "note": "Answer keys are stored exclusively as SHA-256 salted digests. Pass answers JSON to --verify-answers.",
            "questions": [q.to_public_dict() for q in quiz_questions],
        }
        if args.dry_run:
            notes.append(f"[dry-run] Would write quiz JSON to {args.generate_quiz} ({len(quiz_questions)} questions).")
        else:
            qpath = Path(args.generate_quiz)
            qpath.parent.mkdir(parents=True, exist_ok=True)
            qpath.write_text(json.dumps(quiz_payload, indent=2), encoding="utf-8")
            notes.append(f"Wrote comprehension quiz to {qpath} ({len(quiz_questions)} questions).")

    # Handle answer verification -> COMPREHENSION_RECEIPT.json
    if args.verify_answers:
        ans_path = Path(args.verify_answers)
        if not ans_path.exists():
            print(f"Error: answers file not found: {ans_path}", file=sys.stderr)
            return 2
        try:
            ans_payload = json.loads(ans_path.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"Error parsing answers JSON: {exc}", file=sys.stderr)
            return 2

        # Use quiz file if specified in --generate-quiz or embedded in answers payload
        quiz_dicts = [q.to_public_dict() for q in quiz_questions]
        embedded_quiz_path = ans_payload.get("quiz_file") if isinstance(ans_payload, dict) else None
        if embedded_quiz_path and not args.generate_quiz:
            qp = Path(str(embedded_quiz_path))
            if not qp.is_absolute():
                rel = ans_path.parent / qp
                if rel.exists():
                    qp = rel
            if qp.exists():
                loaded_q = json.loads(qp.read_text(encoding="utf-8"))
                quiz_dicts = loaded_q.get("questions", quiz_dicts)
                quiz_pass = int(loaded_q.get("required_score", quiz_pass))
        elif args.generate_quiz and not args.dry_run:
            loaded_q = json.loads(Path(args.generate_quiz).read_text(encoding="utf-8"))
            quiz_dicts = loaded_q.get("questions", quiz_dicts)

        try:
            receipt = verify_quiz_answers(quiz_dicts, ans_payload, diff_text=diff_text, required_score=quiz_pass)
        except Exception as exc:
            print(f"Error verifying answers: {exc}", file=sys.stderr)
            return 2

        receipt_path = Path(args.output) if args.output else Path("COMPREHENSION_RECEIPT.json")
        if args.dry_run:
            notes.append(f"[dry-run] Would write receipt JSON to {receipt_path} (status={receipt['status']}).")
        else:
            receipt_path.parent.mkdir(parents=True, exist_ok=True)
            receipt_path.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
            notes.append(f"Wrote comprehension receipt to {receipt_path} (status={receipt['status']}).")

        if args.format == "json":
            print(json.dumps(receipt, indent=2))
        else:
            print(f"=== Rubber Stamp Comprehension Receipt (prgate v{__version__}) ===")
            print(f"Status:  {receipt['status']} ({receipt['score']}/{receipt['total']}, required {receipt['required_score']})")
            print(f"Receipt: sha256:{receipt['receipt_sha256']}")
            print(f"Diff:    sha256:{receipt['diff_sha256'][:16]}...")
            for pq in receipt["per_question"]:
                mark = "PASS" if pq["matched"] else "FAIL"
                print(f"  {pq['qid']} [{mark}] submitted={pq['submitted']} ({pq['file_path']}:{pq['line']})")
            print(receipt["note"])
            for note in notes:
                print(f"INFO: {note}")

        quiz_exit = 0 if receipt["status"] == "PASSED" else 2
        if args.fail_on and fail_exit != 0:
            return fail_exit
        return quiz_exit

    report = PrGateReport(
        version=__version__,
        source=source_label,
        generated_at=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        raw_added=int(metrics["raw_added"]),
        raw_removed=int(metrics["raw_removed"]),
        raw_churn=int(metrics["raw_churn"]),
        behavioral_added=int(metrics["behavioral_added"]),
        behavioral_removed=int(metrics["behavioral_removed"]),
        behavioral_churn=int(metrics["behavioral_churn"]),
        signal_ratio=float(metrics["signal_ratio"]),
        cognitive_load_score=int(metrics["cognitive_load_score"]),
        category_counts=dict(metrics["category_counts"]),
        category_line_counts=dict(metrics["category_line_counts"]),
        files=files,
        findings=findings,
        highest_severity=highest,
        verdict=verdict,
        fail_on=args.fail_on,
        exit_code=fail_exit,
        issue_keywords=issue_keywords,
        quiz_questions=quiz_questions if (args.generate_quiz or args.format == "json") else [],
        notes=notes,
        quip=quip,
    )

    if args.html:
        # Temporarily ensure quiz cards render in HTML even without --generate-quiz
        html_report = report
        if not html_report.quiz_questions and quiz_questions:
            html_report = PrGateReport(**{**report.__dict__, "quiz_questions": quiz_questions})
        html_content = render_html_dossier(html_report)
        if args.dry_run:
            report.notes.append(f"[dry-run] Would write HTML dossier to {args.html}.")
        else:
            hpath = Path(args.html)
            hpath.parent.mkdir(parents=True, exist_ok=True)
            hpath.write_text(html_content, encoding="utf-8")
            report.notes.append(f"Wrote HTML dossier to {hpath}.")

    if args.format == "json":
        rendered = json.dumps(report.to_dict(), indent=2)
    elif args.format == "markdown":
        rendered = _format_markdown_report(report)
    else:
        rendered = _format_text_report(report)

    if args.output:
        if args.dry_run:
            print(f"[dry-run] Would write report to {args.output}", file=sys.stderr)
        else:
            opath = Path(args.output)
            opath.parent.mkdir(parents=True, exist_ok=True)
            opath.write_text(rendered, encoding="utf-8")
            if args.verbose:
                print(f"[prgate] Wrote report to {opath}", file=sys.stderr)

    print(rendered)
    return fail_exit


if __name__ == "__main__":
    raise SystemExit(main())

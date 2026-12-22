"""Deterministic comprehension quiz generator and SHA-256 receipt verifier."""

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from .diff_slicer import is_comment_or_blank
from .models import DiffHunk, FileDiff, HunkCategory, QuizQuestion

LETTERS = ("A", "B", "C", "D")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_answer(salt: str, qid: str, choice: str) -> str:
    return sha256_text(f"{salt}:{qid}:{choice.strip().upper()}")


def _trim_code(line: str, limit: int = 88) -> str:
    s = line.strip()
    return s if len(s) <= limit else s[: limit - 3] + "..."


def _deterministic_order(seed_key: str, correct_text: str, distractors: List[str]) -> Tuple[Dict[str, str], str]:
    """Place options in a reproducible, non-trivial order keyed by seed_key."""
    items = [correct_text] + distractors[:3]
    while len(items) < 4:
        items.append("Leaves runtime behavior unchanged and only adjusts formatting.")
    indexed = [(sha256_text(f"{seed_key}:{idx}:{text}"), text) for idx, text in enumerate(items)]
    indexed.sort(key=lambda pair: pair[0])
    options: Dict[str, str] = {}
    correct_letter = "A"
    for pos, (_, text) in enumerate(indexed):
        letter = LETTERS[pos]
        options[letter] = text
        if text == correct_text:
            correct_letter = letter
    return options, correct_letter


def _extract_candidate_events(files: List[FileDiff]) -> List[Tuple[int, str, str, int, str, str, str, List[str], str]]:
    """
    Extract ranked mutation candidates:
    (priority, file_path, focus, line, snippet, correct_answer, short_trace, distractors, hint)
    """
    candidates: List[Tuple[int, str, str, int, str, str, str, List[str], str]] = []
    hunks: List[Tuple[FileDiff, DiffHunk]] = []
    for fdiff in files:
        for hunk in fdiff.hunks:
            if hunk.category in (HunkCategory.BEHAVIORAL_CORE, HunkCategory.CONFIG_OR_DEPS, HunkCategory.TEST_DELTA):
                hunks.append((fdiff, hunk))

    # Prefer highest-risk behavioral hunks first
    hunks.sort(
        key=lambda pair: (
            0 if pair[1].category == HunkCategory.BEHAVIORAL_CORE else (1 if pair[1].category == HunkCategory.CONFIG_OR_DEPS else 2),
            -pair[1].risk_score,
            pair[0].path,
            pair[1].primary_line,
        )
    )

    seen_focus_lines = set()
    for fdiff, hunk in hunks:
        dels = [(ln.old_lineno or hunk.primary_line, ln.content) for ln in hunk.lines if ln.kind == "del" and not is_comment_or_blank(ln.content)]
        adds = [(ln.new_lineno or hunk.primary_line, ln.content) for ln in hunk.lines if ln.kind == "add" and not is_comment_or_blank(ln.content)]
        added_joined = "\n".join(c for _, c in adds)

        # Candidate A: Removed guard / auth / expiry / raise / assert
        for lineno, rline in dels:
            if re.search(r"(\bif\s+not\b|\bexp\b|\bexpir|\b401\b|\b403\b|\braise\b|\bassert\b|\bverify_|\bcompare_digest\b|\bpermission\b|\brole\b)", rline, re.I):
                if rline.strip() in added_joined:
                    continue
                trimmed = _trim_code(rline)
                key = (fdiff.path, "removed_guard", lineno)
                if key in seen_focus_lines:
                    continue
                seen_focus_lines.add(key)
                correct = f"Removes the check `{trimmed}`, so that condition is no longer enforced before proceeding."
                distractors = [
                    "Only changes log wording while keeping the same rejection status.",
                    "Adds a stricter rate-limit backoff for repeated requests.",
                    "Moves the same check unchanged into an async background worker.",
                ]
                trace = f"Pick an input that used to trigger `{trimmed}` and trace what {fdiff.path}:{lineno} returns now."
                hint = f"Compare the deleted `-` line at {fdiff.path}:{lineno} against the added lines in the same hunk."
                candidates.append((hunk.risk_score + 30, fdiff.path, "removed_guard", lineno, f"- {trimmed}", correct, trace, distractors, hint))
                break

        # Candidate B: Swallowed exception or bare except
        for i, (lineno, aline) in enumerate(adds):
            stripped = aline.strip()
            if re.match(r"^except(?:\s+(?:Base)?Exception(?:\s+as\s+\w+)?)?\s*:", stripped):
                nxt = adds[i + 1][1].strip() if i + 1 < len(adds) else ""
                if nxt in {"pass", "return None", "return True", "continue"} or stripped.endswith("pass") or re.match(r"^except\s*:\s*$", stripped):
                    key = (fdiff.path, "swallowed_except", lineno)
                    if key in seen_focus_lines:
                        continue
                    seen_focus_lines.add(key)
                    action = nxt if nxt else "suppresses the exception"
                    snippet = f"+ {stripped}" + (f"\n+ {nxt}" if nxt else "")
                    correct = f"Catches broad exceptions via `{stripped}` and `{action}`, hiding failures instead of raising."
                    distractors = [
                        "Retries the failing operation three times with exponential backoff.",
                        "Reraises the original exception after attaching a correlation ID.",
                        "Rejects the request immediately with HTTP 401 Unauthorized.",
                    ]
                    trace = f"Force a parsing or runtime error inside the `try` block at {fdiff.path}:{lineno} and state the exact return value."
                    hint = f"Look at the `except` clause and its immediate body at {fdiff.path}:{lineno}."
                    candidates.append((hunk.risk_score + 25, fdiff.path, "swallowed_except", lineno, snippet, correct, trace, distractors, hint))
                    break

        # Candidate C: Dangerous permissive config flag
        for lineno, aline in adds:
            m = re.search(r"""(allow_origins\s*=\s*\[\s*["']\*["']\s*\]|verify\s*=\s*False|verify_signature["']?\s*[:=]\s*False|verify_exp["']?\s*[:=]\s*False|chmod\s+(?:0o)?777|shell\s*=\s*True|rejectUnauthorized\s*:\s*false)""", aline)
            if m:
                flag = m.group(1)
                key = (fdiff.path, "permissive_flag", lineno)
                if key in seen_focus_lines:
                    continue
                seen_focus_lines.add(key)
                correct = f"Relaxes a security boundary by introducing `{flag}` directly on that execution path."
                distractors = [
                    "Tightens input validation to reject untrusted callers earlier.",
                    "Refactors string formatting without altering runtime behavior.",
                    "Enables stricter read-only caching for static assets.",
                ]
                trace = f"Describe one concrete untrusted caller or request affected by `{flag}` at {fdiff.path}:{lineno}."
                hint = f"Inspect the added literal option `{flag}` at {fdiff.path}:{lineno}."
                candidates.append((hunk.risk_score + 22, fdiff.path, "permissive_flag", lineno, f"+ {_trim_code(aline)}", correct, trace, distractors, hint))
                break

        # Candidate D: General added branch / return / guard change
        for lineno, aline in adds:
            if re.search(r"\b(return|if|elif|raise|assert)\b", aline):
                key = (fdiff.path, "branch_delta", lineno)
                if key in seen_focus_lines:
                    continue
                seen_focus_lines.add(key)
                trimmed = _trim_code(aline)
                correct = f"Introduces the runtime branch/exit `{trimmed}` inside `{fdiff.path}` at line {lineno}."
                distractors = [
                    "Removes all conditional branching from this module permanently.",
                    "Only renames a local variable inside a docstring comment.",
                    "Changes nothing until a separate database migration runs.",
                ]
                trace = f"Give an input that hits `{trimmed}` and write the observable output."
                hint = f"Read the newly added control-flow line at {fdiff.path}:{lineno}."
                candidates.append((hunk.risk_score + 5, fdiff.path, "branch_delta", lineno, f"+ {trimmed}", correct, trace, distractors, hint))
                break

        # Candidate E: Any added statement fallback (useful for small clean diffs)
        if adds:
            lineno, aline = adds[0]
            key = (fdiff.path, "statement_delta", lineno)
            if key not in seen_focus_lines:
                seen_focus_lines.add(key)
                trimmed = _trim_code(aline)
                correct = f"Adds `{trimmed}` to `{fdiff.path}` near line {lineno}."
                distractors = [
                    "Deletes the entire module entry point and disables imports.",
                    "Disables TLS verification globally across the application.",
                    "Skips the full test suite by marking every test ignored.",
                ]
                trace = f"Summarize why `{trimmed}` is needed in `{fdiff.path}`."
                hint = f"Check the first added behavioral line in {fdiff.path}:{lineno}."
                candidates.append((hunk.risk_score, fdiff.path, "statement_delta", lineno, f"+ {trimmed}", correct, trace, distractors, hint))

    # Highest priority first, break ties stably by path/line/focus
    candidates.sort(key=lambda item: (-item[0], item[1], item[3], item[2]))
    return candidates


def generate_comprehension_quiz(
    files: List[FileDiff],
    num_questions: int = 3,
) -> List[QuizQuestion]:
    """Generate grounded comprehension questions with SHA-256 salted answer digests."""
    candidates = _extract_candidate_events(files)
    # Prefer high-risk focus types (removed_guard, swallowed_except, permissive_flag) before general branch/statement fallbacks
    focus_rank = {
        "removed_guard": 0,
        "swallowed_except": 1,
        "permissive_flag": 2,
        "branch_delta": 3,
        "statement_delta": 4,
    }
    prioritized = sorted(candidates, key=lambda item: (focus_rank.get(item[2], 9), -item[0], item[1], item[3]))
    selected: List[Tuple[int, str, str, int, str, str, str, List[str], str]] = []
    seen_focus: set[str] = set()
    leftover: List[Tuple[int, str, str, int, str, str, str, List[str], str]] = []
    for cand in prioritized:
        focus = cand[2]
        if focus not in seen_focus and len(selected) < num_questions:
            selected.append(cand)
            seen_focus.add(focus)
        else:
            leftover.append(cand)
    for cand in leftover:
        if len(selected) >= num_questions:
            break
        selected.append(cand)
    questions: List[QuizQuestion] = []

    focus_prompts = {
        "removed_guard": "In `{path}` near line {line}, what effect does the removed line below have on runtime behavior?",
        "swallowed_except": "In `{path}` near line {line}, what happens if an error fires inside the guarded block?",
        "permissive_flag": "In `{path}` near line {line}, what security or runtime effect does the added flag introduce?",
        "branch_delta": "In `{path}` near line {line}, what exact control-flow change was added by this hunk?",
        "statement_delta": "In `{path}` near line {line}, which change actually appears in this diff hunk?",
    }

    for idx, (priority, path, focus, line, snippet, correct, trace, distractors, hint) in enumerate(selected, start=1):
        qid = f"Q{idx}"
        seed_key = f"{path}:{line}:{focus}:{snippet}"
        options, correct_letter = _deterministic_order(seed_key, correct, distractors)
        salt = secrets.token_hex(16)
        digest = hash_answer(salt, qid, correct_letter)
        prompt = focus_prompts.get(focus, focus_prompts["statement_delta"]).format(path=path, line=line)
        questions.append(
            QuizQuestion(
                qid=qid,
                file_path=path,
                line=line,
                risk_score=min(100, priority),
                focus=focus,
                prompt=prompt,
                short_trace=trace,
                code_snippet=snippet,
                options=options,
                salt=salt,
                answer_sha256=digest,
                hint=hint,
            )
        )
    return questions


def verify_quiz_answers(
    quiz_questions: List[dict],
    submitted_payload: dict,
    diff_text: str,
    required_score: Optional[int] = None,
) -> dict:
    """Grade submitted answers against SHA-256 salted digests and build COMPREHENSION_RECEIPT."""
    raw_answers = submitted_payload.get("answers", submitted_payload)
    if not isinstance(raw_answers, dict):
        raise ValueError("Answers JSON must be an object mapping Q1/Q2/Q3 to option letters (or contain an 'answers' object).")

    total = len(quiz_questions)
    needed = total if required_score is None else min(total, max(1, int(required_score)))
    per_question: List[dict] = []
    score = 0

    for q in quiz_questions:
        qid = str(q["qid"])
        salt = str(q["salt"])
        expected_digest = str(q["answer_sha256"])
        submitted_raw = str(raw_answers.get(qid, "")).strip().upper()
        submitted_digest = hash_answer(salt, qid, submitted_raw) if submitted_raw else ""
        matched = bool(submitted_raw) and (submitted_digest == expected_digest)
        if matched:
            score += 1
        per_question.append(
            {
                "qid": qid,
                "file_path": q.get("file_path", ""),
                "line": q.get("line", 0),
                "submitted": submitted_raw or "(blank)",
                "matched": matched,
                "expected_sha256": expected_digest,
                "submitted_sha256": submitted_digest or None,
            }
        )

    passed = score >= needed
    diff_sha = sha256_text(diff_text)
    quiz_sha = sha256_text("|".join(str(q["answer_sha256"]) for q in quiz_questions))
    verified_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    receipt_body = f"{diff_sha}|{quiz_sha}|{score}/{total}|{'PASSED' if passed else 'BLOCKED'}|{verified_at}"
    receipt_sha = sha256_text(receipt_body)

    return {
        "schema": "rubber-stamp.comprehension-receipt.v1",
        "status": "PASSED" if passed else "BLOCKED",
        "score": score,
        "total": total,
        "required_score": needed,
        "diff_sha256": diff_sha,
        "quiz_sha256": quiz_sha,
        "receipt_sha256": receipt_sha,
        "verified_at": verified_at,
        "per_question": per_question,
        "note": (
            "Reviewer answered every required question accurately. Safe to merge once CI is green."
            if passed
            else "Comprehension gate blocked. Inspect the flagged hunks and re-run --verify-answers."
        ),
    }

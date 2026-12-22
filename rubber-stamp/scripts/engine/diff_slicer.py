"""Unified git diff parser, hunk classifier, and cognitive-load slicer."""

from __future__ import annotations

import re
import subprocess
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Tuple

from .models import DiffHunk, DiffLine, FileDiff, HunkCategory

HUNK_HEADER_RE = re.compile(
    r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@(.*)$"
)
DIFF_GIT_RE = re.compile(r"^diff --git\s+(.+?)\s+(.+?)\s*$")
COMMENT_LINE_RE = re.compile(
    r"^\s*(?:#|//|/\*|\*|\*/|<!--|-->|\"\"\"|''')"
)
RANGE_SAFETY_RE = re.compile(r"^[A-Za-z0-9._/@^~:\-]+\.{2,3}[A-Za-z0-9._/@^~:\-]*$|^[A-Za-z0-9._/@^~:\-]+$")

HIGH_RISK_TOKENS: List[Tuple[re.Pattern[str], int, str]] = [
    (re.compile(r"\b(auth|token|jwt|session|oauth|credential|secret|password|apikey|api_key)\b", re.I), 18, "touches auth or secret flow"),
    (re.compile(r"\b(exp|expir|expiry|expired|iat|nbf|ttl|verify_exp|verify_signature)\b", re.I), 20, "modifies expiry or signature check"),
    (re.compile(r"\b(401|403|unauthorized|forbidden|permission|role|admin|acl|rbac|scope)\b", re.I), 18, "modifies access control decision"),
    (re.compile(r"\b(allow_origins|cors|chmod|0o?777|verify\s*=\s*False|rejectUnauthorized|shell\s*=\s*True|debug\s*=\s*True)\b", re.I), 24, "contains permissive security flag"),
    (re.compile(r"\bexcept(?:\s+(?:Base)?Exception)?\s*:", re.I), 16, "adds broad exception handler"),
    (re.compile(r"\b(raise|assert|return\s+None|return\s+False|return\s+True)\b"), 10, "alters guard or early-exit path"),
    (re.compile(r"\b(sql|execute|query|cursor|subprocess|eval|exec|pickle|yaml\.load)\b", re.I), 18, "touches injection-sensitive sink"),
]

TEST_EXTENSIONS = (".test.", ".spec.")
CONFIG_EXTENSIONS = {
    ".json", ".toml", ".yaml", ".yml", ".ini", ".cfg", ".conf",
    ".env", ".lock", ".xml", ".properties", ".gradle",
}
CONFIG_NAMES = {
    "Dockerfile", "Makefile", "Pipfile", "requirements.txt", "requirements-dev.txt",
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "pyproject.toml", "setup.cfg", "setup.py", "Cargo.toml", "Cargo.lock",
    "go.mod", "go.sum", ".gitignore", ".editorconfig",
}
DOC_EXTENSIONS = {".md", ".rst", ".txt", ".adoc", ".org"}
DOC_NAMES = {"LICENSE", "CHANGELOG", "README", "CONTRIBUTING", "NOTICE"}


def _clean_path(raw: str) -> str:
    path = raw.strip()
    if len(path) >= 2 and path[0] == '"' and path[-1] == '"':
        path = path[1:-1]
    if path.startswith("a/") or path.startswith("b/"):
        path = path[2:]
    return path.replace("\\", "/")


def _is_test_path(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    parts = norm.split("/")
    name = parts[-1] if parts else norm
    if any(p in {"test", "tests", "__tests__", "spec", "specs"} for p in parts[:-1]):
        return True
    if name.startswith("test_") or name.endswith("_test.py") or name.endswith("_test.go"):
        return True
    if name.endswith("_spec.rb") or name == "conftest.py":
        return True
    return any(tok in name for tok in TEST_EXTENSIONS)


def _is_config_path(path: str) -> bool:
    norm = path.replace("\\", "/")
    p = PurePosixPath(norm)
    if norm.startswith(".github/") or "/.github/" in norm:
        return True
    if p.name in CONFIG_NAMES:
        return True
    if p.suffix.lower() in CONFIG_EXTENSIONS:
        return True
    return p.name.startswith("requirements") and p.suffix.lower() == ".txt"


def _is_docs_path(path: str) -> bool:
    norm = path.replace("\\", "/")
    p = PurePosixPath(norm)
    parts = [part.lower() for part in p.parts]
    if "docs" in parts[:-1] and p.suffix.lower() in DOC_EXTENSIONS:
        return True
    if p.stem.upper() in DOC_NAMES or p.name in DOC_NAMES:
        return True
    return p.suffix.lower() in DOC_EXTENSIONS


def is_comment_or_blank(text: str) -> bool:
    stripped = text.strip()
    if not stripped:
        return True
    return bool(COMMENT_LINE_RE.match(stripped))


def _normalize_ws(text: str) -> str:
    return re.sub(r"\s+", "", text)


def _strip_quotes_and_ws(text: str) -> str:
    return _normalize_ws(text).replace("'", '"').rstrip(";,")


def _compute_diff_git_paths(line: str) -> Tuple[str, str]:
    match = DIFF_GIT_RE.match(line)
    if not match:
        return "", ""
    return _clean_path(match.group(1)), _clean_path(match.group(2))


def run_git_diff(diff_range: str, cwd: Optional[str] = None) -> str:
    """Safely invoke git diff for a revision range without shell=True."""
    cleaned = diff_range.strip()
    if not cleaned or cleaned.startswith("-"):
        raise ValueError(f"Unsafe or empty git range: {diff_range!r}")
    if not RANGE_SAFETY_RE.match(cleaned):
        raise ValueError(
            f"Git range {diff_range!r} contains unsupported characters. "
            "Use standard revision syntax like main..HEAD or HEAD~1..HEAD."
        )
    cmd = ["git", "diff", "--no-color", "--unified=3", cleaned]
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("git executable not found on PATH. Pass --diff FILE instead.") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
        raise RuntimeError(f"git diff failed for {cleaned}: {detail}")
    return proc.stdout


def parse_unified_diff(diff_text: str) -> List[FileDiff]:
    """Parse unified git diff text into structured FileDiff and DiffHunk records."""
    files: List[FileDiff] = []
    current_file: Optional[FileDiff] = None
    current_hunk: Optional[DiffHunk] = None
    old_line = 0
    new_line = 0

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            old_p, new_p = _compute_diff_git_paths(raw_line)
            current_file = FileDiff(old_path=old_p, new_path=new_p, status="modified")
            files.append(current_file)
            current_hunk = None
            continue

        if raw_line.startswith("new file mode "):
            if current_file is not None:
                current_file.status = "added"
            continue

        if raw_line.startswith("deleted file mode "):
            if current_file is not None:
                current_file.status = "deleted"
            continue

        if raw_line.startswith("rename from "):
            if current_file is not None:
                current_file.old_path = _clean_path(raw_line[len("rename from "):])
                current_file.status = "renamed"
            continue

        if raw_line.startswith("rename to "):
            if current_file is not None:
                current_file.new_path = _clean_path(raw_line[len("rename to "):])
                current_file.status = "renamed"
            continue

        if raw_line.startswith("Binary files ") or raw_line.startswith("GIT binary patch"):
            if current_file is not None:
                current_file.status = "binary"
            current_hunk = None
            continue

        if raw_line.startswith("--- "):
            old_p = _clean_path(raw_line[4:])
            if current_file is None or (current_hunk is not None and not old_p.startswith("@@")):
                if current_file is None:
                    current_file = FileDiff(old_path=old_p, new_path=old_p, status="modified")
                    files.append(current_file)
            else:
                current_file.old_path = old_p
                if old_p == "/dev/null":
                    current_file.status = "added"
            current_hunk = None
            continue

        if raw_line.startswith("+++ "):
            new_p = _clean_path(raw_line[4:])
            if current_file is None:
                current_file = FileDiff(old_path=new_p, new_path=new_p, status="modified")
                files.append(current_file)
            else:
                current_file.new_path = new_p
                if new_p == "/dev/null":
                    current_file.status = "deleted"
            current_hunk = None
            continue

        hunk_match = HUNK_HEADER_RE.match(raw_line)
        if hunk_match:
            if current_file is None:
                current_file = FileDiff(old_path="unknown", new_path="unknown", status="modified")
                files.append(current_file)
            old_start = int(hunk_match.group(1))
            old_count = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
            new_start = int(hunk_match.group(3))
            new_count = int(hunk_match.group(4)) if hunk_match.group(4) is not None else 1
            current_hunk = DiffHunk(
                file_path=current_file.path,
                old_start=old_start,
                old_count=old_count,
                new_start=new_start,
                new_count=new_count,
                header=raw_line,
                is_new_file=(current_file.status == "added"),
                is_deleted_file=(current_file.status == "deleted"),
                is_renamed=(current_file.status == "renamed"),
            )
            current_file.hunks.append(current_hunk)
            old_line = old_start
            new_line = new_start
            continue

        if current_hunk is None:
            continue

        if raw_line.startswith("\\ No newline at end of file"):
            continue

        if raw_line.startswith("+"):
            current_hunk.lines.append(
                DiffLine(kind="add", old_lineno=None, new_lineno=new_line, content=raw_line[1:])
            )
            current_hunk.added_lines += 1
            new_line += 1
        elif raw_line.startswith("-"):
            current_hunk.lines.append(
                DiffLine(kind="del", old_lineno=old_line, new_lineno=None, content=raw_line[1:])
            )
            current_hunk.removed_lines += 1
            old_line += 1
        elif raw_line.startswith(" ") or raw_line == "":
            content = raw_line[1:] if raw_line.startswith(" ") else ""
            current_hunk.lines.append(
                DiffLine(kind="context", old_lineno=old_line, new_lineno=new_line, content=content)
            )
            old_line += 1
            new_line += 1

    for fdiff in files:
        path = fdiff.path
        fdiff.is_test = _is_test_path(path)
        fdiff.is_config = (not fdiff.is_test) and _is_config_path(path)
        fdiff.is_docs = (not fdiff.is_test) and (not fdiff.is_config) and _is_docs_path(path)
        for hunk in fdiff.hunks:
            hunk.file_path = path
            _classify_and_score_hunk(fdiff, hunk)

    return files


def _classify_and_score_hunk(fdiff: FileDiff, hunk: DiffHunk) -> None:
    adds = [ln.content for ln in hunk.lines if ln.kind == "add"]
    dels = [ln.content for ln in hunk.lines if ln.kind == "del"]

    if fdiff.is_test:
        hunk.category = HunkCategory.TEST_DELTA
        hunk.behavioral_added = sum(1 for c in adds if not is_comment_or_blank(c))
        hunk.behavioral_removed = sum(1 for c in dels if not is_comment_or_blank(c))
        hunk.risk_score = min(40, 10 + hunk.behavioral_added + hunk.behavioral_removed)
        hunk.risk_reasons = ["test suite delta"]
        return

    if fdiff.is_docs:
        hunk.category = HunkCategory.DOCS_COMMENTS
        hunk.behavioral_added = 0
        hunk.behavioral_removed = 0
        hunk.risk_score = 5
        hunk.risk_reasons = ["documentation change"]
        return

    if fdiff.is_config:
        hunk.category = HunkCategory.CONFIG_OR_DEPS
        hunk.behavioral_added = sum(1 for c in adds if not is_comment_or_blank(c))
        hunk.behavioral_removed = sum(1 for c in dels if not is_comment_or_blank(c))
        score = 20 + min(30, hunk.behavioral_added * 2)
        reasons = ["config or dependency delta"]
        combined = "\n".join(adds + dels)
        if re.search(r"(allow_origins|secret|token|auth|permissions|debug|verify|chmod)", combined, re.I):
            score = min(90, score + 30)
            reasons.append("security-relevant configuration key")
        hunk.risk_score = score
        hunk.risk_reasons = reasons
        return

    # Code file: check cosmetic-only and comment-only diffs first
    non_blank_adds = [c for c in adds if c.strip()]
    non_blank_dels = [c for c in dels if c.strip()]

    if not non_blank_adds and not non_blank_dels:
        hunk.category = HunkCategory.COSMETIC_NOISE
        hunk.behavioral_added = 0
        hunk.behavioral_removed = 0
        hunk.risk_score = 2
        hunk.risk_reasons = ["whitespace-only churn"]
        return

    norm_adds = sorted(_strip_quotes_and_ws(c) for c in non_blank_adds)
    norm_dels = sorted(_strip_quotes_and_ws(c) for c in non_blank_dels)
    if norm_adds and norm_adds == norm_dels:
        hunk.category = HunkCategory.COSMETIC_NOISE
        hunk.behavioral_added = 0
        hunk.behavioral_removed = 0
        hunk.risk_score = 4
        hunk.risk_reasons = ["formatting/quote-only churn"]
        return

    beh_adds = [c for c in adds if not is_comment_or_blank(c)]
    beh_dels = [c for c in dels if not is_comment_or_blank(c)]
    hunk.behavioral_added = len(beh_adds)
    hunk.behavioral_removed = len(beh_dels)

    if not beh_adds and not beh_dels:
        hunk.category = HunkCategory.DOCS_COMMENTS
        hunk.risk_score = 6
        hunk.risk_reasons = ["comment-only edit in code file"]
        return

    # Behavioral hunk scoring
    hunk.category = HunkCategory.BEHAVIORAL_CORE
    score = 25 + min(18, (len(beh_adds) + len(beh_dels)) * 2)
    reasons: List[str] = []

    path_lower = fdiff.path.lower()
    if any(k in path_lower for k in ("auth", "security", "crypto", "perm", "token", "login", "session", "middleware", "guard")):
        score += 18
        reasons.append("security-sensitive module path")

    combined = "\n".join(beh_adds + beh_dels)
    for pattern, weight, reason in HIGH_RISK_TOKENS:
        if pattern.search(combined):
            score += weight
            reasons.append(reason)

    removed_text = "\n".join(beh_dels)
    if re.search(r"\b(if\s+not|raise|assert|401|403|verify_exp|verify_signature|is_expired)\b", removed_text):
        score += 20
        reasons.append("removes conditional guard or check")

    added_text = "\n".join(beh_adds)
    if re.search(r"except\s*(?:(?:Base)?Exception)?\s*:\s*(?:\n\s*)?pass\b", added_text):
        score += 22
        reasons.append("swallows exception silently")

    hunk.risk_score = min(100, score)
    hunk.risk_reasons = reasons or ["behavioral code delta"]


def summarize_metrics(files: List[FileDiff]) -> Dict[str, object]:
    """Compute churn, signal ratio, category breakdowns, and cognitive load (0-100)."""
    raw_added = 0
    raw_removed = 0
    behavioral_added = 0
    behavioral_removed = 0
    cat_hunks: Dict[str, int] = {cat.value: 0 for cat in HunkCategory}
    cat_lines: Dict[str, int] = {cat.value: 0 for cat in HunkCategory}
    max_hunk_risk = 0
    high_risk_hunks = 0
    core_files = 0

    for fdiff in files:
        has_core = False
        for hunk in fdiff.hunks:
            raw_added += hunk.added_lines
            raw_removed += hunk.removed_lines
            cat_hunks[hunk.category.value] += 1
            cat_lines[hunk.category.value] += hunk.added_lines + hunk.removed_lines
            if hunk.category == HunkCategory.BEHAVIORAL_CORE:
                has_core = True
                behavioral_added += hunk.behavioral_added
                behavioral_removed += hunk.behavioral_removed
                max_hunk_risk = max(max_hunk_risk, hunk.risk_score)
                if hunk.risk_score >= 60:
                    high_risk_hunks += 1
        if has_core:
            core_files += 1

    raw_churn = raw_added + raw_removed
    behavioral_churn = behavioral_added + behavioral_removed
    signal_ratio = (behavioral_churn / raw_churn) if raw_churn > 0 else 1.0

    noise_lines = max(0, raw_churn - behavioral_churn)
    load = 0.0
    load += min(35.0, behavioral_churn * 1.4)
    load += min(20.0, noise_lines * 0.25)
    load += min(15.0, core_files * 5.0)
    load += min(30.0, high_risk_hunks * 12.0 + (max_hunk_risk * 0.12 if high_risk_hunks == 0 else 0))
    cognitive_load = int(round(min(100.0, load)))

    return {
        "raw_added": raw_added,
        "raw_removed": raw_removed,
        "raw_churn": raw_churn,
        "behavioral_added": behavioral_added,
        "behavioral_removed": behavioral_removed,
        "behavioral_churn": behavioral_churn,
        "signal_ratio": signal_ratio,
        "cognitive_load_score": cognitive_load,
        "category_counts": cat_hunks,
        "category_line_counts": cat_lines,
    }

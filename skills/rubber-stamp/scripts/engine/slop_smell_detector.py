"""Deterministic slop & risk forensics scanner (6 smell classes)."""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Set, Tuple

from .diff_slicer import is_comment_or_blank
from .models import DiffHunk, FileDiff, HunkCategory, SlopFinding, SlopSeverity

DEFAULT_CONFIG: Dict[str, object] = {
    "max_unrelated_churn_ratio": 0.40,
    "untested_risk_threshold": 35,
    "min_drift_lines": 4,
    "narrator_overlap_threshold": 0.60,
    "quiz_questions": 3,
    "quiz_pass_score": 3,
}

STOPWORDS: Set[str] = {
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "can", "do", "does",
    "for", "from", "get", "has", "have", "how", "if", "in", "into", "is", "it",
    "its", "may", "must", "new", "no", "not", "of", "on", "only", "or", "our",
    "out", "own", "self", "set", "should", "so", "some", "such", "than", "that",
    "the", "their", "then", "there", "these", "this", "to", "up", "use", "using",
    "was", "we", "were", "when", "where", "which", "while", "who", "will", "with",
    "without", "would", "you", "your", "fix", "bug", "issue", "pr", "pull", "request",
    "add", "added", "update", "updated", "change", "changed", "make", "made", "need",
    "needs", "ensure", "properly", "correct", "correctly", "return", "value", "values",
    "code", "file", "files", "function", "method", "class", "line", "lines", "true",
    "false", "none", "null", "var", "let", "const", "def",
}

GENERIC_IDENTIFIERS: Set[str] = {
    "self", "cls", "args", "kwargs", "data", "item", "items", "result", "res",
    "value", "val", "key", "keys", "name", "text", "msg", "err", "error", "exc",
    "str", "int", "float", "bool", "dict", "list", "set", "tuple", "len", "print",
    "range", "open", "type", "isinstance", "none", "true", "false", "return",
    "def", "class", "import", "from", "pass", "else", "elif", "try", "except",
    "finally", "with", "async", "await", "function", "const", "let", "var", "new",
    "this", "null", "undefined", "export", "default", "module", "require",
}

COMMENT_PREFIX_RE = re.compile(r"^\s*(?:#|//)\s*(.+?)\s*$")
PY_DEF_RE = re.compile(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)")
JS_DEF_RE = re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")
JS_ARROW_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?\([^)]*\)\s*=>\s*([A-Za-z_$][A-Za-z0-9_$.]*\s*\(.*\))\s*;?\s*$"
)
IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

GUARD_LINE_RE = re.compile(
    r"(?:\bif\s+not\b|\bif\b.*(?:is\s+None|==\s*None|!=\s*|<\s*|>\s*|expired|invalid|unauthorized|forbidden|role|admin|exp|sig)|"
    r"\braise\b|\bassert\b|\b401\b|\b403\b|\bUnauthorized\b|\bForbidden\b|\bverify_signature\b|\bverify_exp\b|"
    r"\bcompare_digest\b|\bhas_permission\b|\bcheck_auth\b|\bvalidate_token\b)",
    re.I,
)
DANGEROUS_ADD_PATTERNS: List[Tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"""allow_origins\s*=\s*\[\s*["']\*["']\s*\]"""), "CORS wildcard allow_origins=['*']", "Restrict allow_origins to explicit trusted origins."),
    (re.compile(r"\bchmod\s+(?:0o)?777\b|0o777"), "World-writable chmod 777 permission", "Use least-privilege permissions (for example 0o600 or 0o644)."),
    (re.compile(r"\bverify\s*=\s*False\b"), "TLS certificate verification disabled (verify=False)", "Keep TLS verification enabled and pass a valid CA bundle if needed."),
    (re.compile(r"\brejectUnauthorized\s*:\s*false\b"), "TLS certificate verification disabled (rejectUnauthorized: false)", "Enable TLS verification in production HTTP clients."),
    (re.compile(r"""["']?verify_signature["']?\s*[:=]\s*False\b"""), "JWT signature verification disabled", "Keep verify_signature=True and load the expected signing key."),
    (re.compile(r"""["']?verify_exp["']?\s*[:=]\s*False\b"""), "JWT expiration verification disabled", "Keep verify_exp=True so expired tokens get rejected."),
    (re.compile(r"\bshell\s*=\s*True\b"), "Subprocess invoked with shell=True", "Pass an argv list with shell=False to block command injection."),
    (re.compile(r"\beval\s*\("), "Dynamic eval() call introduced", "Replace eval() with safe parsing or an explicit dispatch table."),
]
TEST_SKIP_RE = re.compile(
    r"(?:@pytest\.mark\.skip|@unittest\.skip|pytest\.skip\s*\(|\bxit\s*\(|\bit\.skip\s*\(|\bdescribe\.skip\s*\(|\bassert\s+True\b)"
)
TEST_ASSERT_RE = re.compile(
    r"(?:\bassert\b|\bpytest\.raises\b|\bassertRaises\b|\bassertEqual\b|\bassertTrue\b|\bassertFalse\b|\bexpect\s*\()"
)
NARRATOR_WHY_TOKENS = {"because", "since", "workaround", "invariant", "cve", "rfc", "hack", "bug", "legacy", "note:", "todo:", "fixme:"}
NARRATOR_VERB_RE = re.compile(
    r"^(?:increment|decrement|return|check|set|initialize|init|create|call|define|import|loop|iterate|assign|get|fetch|store|append|add|remove|delete|print|log|convert|parse|format|update|validate|handle)\b",
    re.I,
)


def _split_identifier_tokens(text: str) -> Set[str]:
    tokens: Set[str] = set()
    for ident in IDENT_RE.findall(text):
        low = ident.lower()
        if len(low) >= 3 and low not in GENERIC_IDENTIFIERS and low not in STOPWORDS:
            tokens.add(low)
        # Split camelCase and snake_case subtokens
        parts = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", ident).lower().split("_")
        for part in parts:
            if len(part) >= 3 and part not in GENERIC_IDENTIFIERS and part not in STOPWORDS:
                tokens.add(part)
    return tokens


def extract_issue_keywords(issue_text: str) -> List[str]:
    if not issue_text or not issue_text.strip():
        return []
    tokens = _split_identifier_tokens(issue_text)
    # Also retain explicit filenames/stems mentioned in issue text
    for match in re.findall(r"[A-Za-z0-9_/\-]+\.(?:py|js|ts|tsx|jsx|go|rs|java|rb|yaml|yml|json)", issue_text):
        stem = PurePosixPath(match).stem.lower()
        if len(stem) >= 3:
            tokens.add(stem)
        tokens.update(_split_identifier_tokens(stem))
    return sorted(tokens)


def _file_tokens(fdiff: FileDiff) -> Set[str]:
    tokens = _split_identifier_tokens(PurePosixPath(fdiff.path).stem)
    for hunk in fdiff.hunks:
        tokens.update(_split_identifier_tokens(hunk.header))
        for line in hunk.lines:
            if line.kind in ("add", "del"):
                tokens.update(_split_identifier_tokens(line.content))
    return tokens


def _file_def_names(fdiff: FileDiff) -> Set[str]:
    names: Set[str] = set()
    for hunk in fdiff.hunks:
        for line in hunk.lines:
            if line.kind == "add":
                m = PY_DEF_RE.match(line.content)
                if m:
                    names.add(m.group(2))
                m2 = JS_DEF_RE.match(line.content)
                if m2:
                    names.add(m2.group(1))
    return names


def _detect_unrelated_churn(
    files: List[FileDiff],
    issue_keywords: Set[str],
    threshold: float,
) -> List[SlopFinding]:
    code_files = [
        f for f in files
        if not f.is_test and not f.is_docs and not f.is_config and f.total_churn > 0
    ]
    if len(code_files) < 2:
        return []

    total_churn = sum(f.total_churn for f in code_files)
    if total_churn == 0:
        return []

    # Determine anchor core files
    if issue_keywords:
        anchors = [
            f for f in code_files
            if bool(_file_tokens(f) & issue_keywords)
        ]
        if not anchors:
            anchors = [max(code_files, key=lambda f: f.max_risk)]
    else:
        max_r = max(f.max_risk for f in code_files)
        anchors = [f for f in code_files if f.max_risk >= max(50, max_r - 12)]
        if not anchors:
            anchors = [max(code_files, key=lambda f: f.max_risk)]

    anchor_paths = {f.path for f in anchors}
    core_tokens: Set[str] = set(issue_keywords)
    for af in anchors:
        core_tokens.update(_file_tokens(af))

    unrelated: List[FileDiff] = []
    for fdiff in code_files:
        if fdiff.path in anchor_paths:
            continue
        ftoks = _file_tokens(fdiff)
        # Check if core files call symbols defined here or share any meaningful token
        if not (ftoks & core_tokens):
            unrelated.append(fdiff)

    unrelated_churn = sum(f.total_churn for f in unrelated)
    ratio = unrelated_churn / total_churn
    if unrelated and ratio > threshold:
        names = ", ".join(f"{f.path} ({f.total_churn} lines)" for f in unrelated[:5])
        first = unrelated[0]
        first_line = first.hunks[0].primary_line if first.hunks else 1
        return [
            SlopFinding(
                rule_id="SLOP-001",
                severity=SlopSeverity.SLOP,
                title="Unrelated churn exceeds threshold",
                message=(
                    f"{unrelated_churn}/{total_churn} code lines ({ratio:.0%}) touch files "
                    f"with zero identifier or issue overlap against core changes "
                    f"(limit {threshold:.0%})."
                ),
                file_path=first.path,
                line=first_line,
                evidence=names,
                remediation="Split unrelated refactors or helper churn into a separate pull request.",
            )
        ]
    return []


def _detect_hollow_wrappers(files: List[FileDiff]) -> List[SlopFinding]:
    findings: List[SlopFinding] = []
    for fdiff in files:
        if fdiff.is_test or fdiff.is_docs or fdiff.is_config:
            continue
        for hunk in fdiff.hunks:
            added_seq = [(ln.new_lineno or hunk.primary_line, ln.content) for ln in hunk.lines if ln.kind == "add"]
            i = 0
            while i < len(added_seq):
                lineno, line = added_seq[i]
                arrow_m = JS_ARROW_RE.match(line)
                if arrow_m:
                    fn_name, call_expr = arrow_m.group(1), arrow_m.group(2).strip()
                    findings.append(
                        SlopFinding(
                            rule_id="SLOP-002",
                            severity=SlopSeverity.SLOP,
                            title="Hollow pass-through wrapper",
                            message=f"Added wrapper `{fn_name}` only forwards straight to `{call_expr}`.",
                            file_path=fdiff.path,
                            line=lineno,
                            evidence=line.strip(),
                            remediation=f"Call `{call_expr.split('(')[0]}` directly unless `{fn_name}` adds validation or an explicit interface boundary.",
                        )
                    )
                    i += 1
                    continue

                py_m = PY_DEF_RE.match(line)
                if py_m:
                    base_indent = len(py_m.group(1))
                    fn_name = py_m.group(2)
                    body_lines: List[str] = []
                    j = i + 1
                    while j < len(added_seq):
                        _, bline = added_seq[j]
                        if not bline.strip():
                            j += 1
                            continue
                        indent = len(bline) - len(bline.lstrip(" "))
                        if indent <= base_indent:
                            break
                        stripped = bline.strip()
                        # Ignore comments and single-line docstrings
                        if stripped.startswith("#") or (
                            len(body_lines) == 0
                            and ((stripped.startswith('"""') and stripped.endswith('"""') and len(stripped) > 6)
                                 or (stripped.startswith("'''") and stripped.endswith("'''") and len(stripped) > 6))
                        ):
                            j += 1
                            continue
                        body_lines.append(stripped)
                        j += 1
                    if len(body_lines) == 1:
                        stmt = body_lines[0]
                        if re.match(r"^return\s+(?:await\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*\([^)]*\)\s*$", stmt):
                            findings.append(
                                SlopFinding(
                                    rule_id="SLOP-002",
                                    severity=SlopSeverity.SLOP,
                                    title="Hollow pass-through wrapper",
                                    message=f"Added function `{fn_name}` contains a single delegating return statement with zero added logic.",
                                    file_path=fdiff.path,
                                    line=lineno,
                                    evidence=f"{line.strip()}  ->  {stmt}",
                                    remediation="Delete the wrapper and call the inner function directly.",
                                )
                            )
                    i = max(i + 1, j)
                    continue

                js_m = JS_DEF_RE.match(line)
                if js_m and "{" in line:
                    fn_name = js_m.group(1)
                    body_lines = []
                    j = i + 1
                    while j < len(added_seq):
                        _, bline = added_seq[j]
                        stripped = bline.strip()
                        if stripped == "}":
                            j += 1
                            break
                        if stripped and not stripped.startswith("//"):
                            body_lines.append(stripped)
                        j += 1
                    if len(body_lines) == 1 and re.match(
                        r"^return\s+(?:await\s+)?[A-Za-z_$][A-Za-z0-9_$.]*\s*\([^)]*\)\s*;?$",
                        body_lines[0],
                    ):
                        findings.append(
                            SlopFinding(
                                rule_id="SLOP-002",
                                severity=SlopSeverity.SLOP,
                                title="Hollow pass-through wrapper",
                                message=f"Added function `{fn_name}` only forwards to one inner call.",
                                file_path=fdiff.path,
                                line=lineno,
                                evidence=f"{line.strip()} {body_lines[0]}",
                                remediation="Remove the redundant delegation layer.",
                            )
                        )
                    i = max(i + 1, j)
                    continue

                i += 1
    return findings


def _comment_words(text: str) -> Set[str]:
    words = set()
    for raw in IDENT_RE.findall(text.lower()):
        if len(raw) >= 3 and raw not in {"the", "and", "for", "this", "that", "into", "from", "with", "now", "here"}:
            words.add(raw)
    return words


def _detect_narrator_comments(files: List[FileDiff], overlap_threshold: float) -> List[SlopFinding]:
    findings: List[SlopFinding] = []
    for fdiff in files:
        if fdiff.is_docs or fdiff.is_config:
            continue
        for hunk in fdiff.hunks:
            lines = hunk.lines
            for idx, line in enumerate(lines):
                if line.kind != "add":
                    continue
                cm = COMMENT_PREFIX_RE.match(line.content)
                if not cm:
                    continue
                comment_body = cm.group(1).strip()
                lower_body = comment_body.lower()
                if len(comment_body) < 8 or any(tok in lower_body for tok in NARRATOR_WHY_TOKENS):
                    continue

                # Find the next non-blank, non-comment code line
                next_code = None
                for k in range(idx + 1, min(idx + 4, len(lines))):
                    cand = lines[k]
                    if cand.kind == "del":
                        continue
                    if not is_comment_or_blank(cand.content):
                        next_code = cand
                        break
                if next_code is None:
                    continue

                c_words = _comment_words(comment_body)
                if not c_words:
                    continue
                # Expand operators in adjacent code line into verb tokens
                code_text = next_code.content
                code_words = set()
                for tok in IDENT_RE.findall(code_text):
                    code_words.add(tok.lower())
                    for part in re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", tok).lower().split("_"):
                        if len(part) >= 2:
                            code_words.add(part)
                if "+=" in code_text:
                    code_words.update({"increment", "add", "increase"})
                if "-=" in code_text:
                    code_words.update({"decrement", "subtract", "decrease"})
                if re.search(r"\bif\b", code_text):
                    code_words.update({"check", "verify", "test"})
                if re.search(r"\bfor\b|\bwhile\b", code_text):
                    code_words.update({"loop", "iterate", "each"})
                if re.search(r"\breturn\b", code_text):
                    code_words.add("return")
                if "=" in code_text and "==" not in code_text:
                    code_words.update({"set", "assign", "initialize", "init", "create", "store"})
                if re.search(r"\bdef\b|\bfunction\b", code_text):
                    code_words.update({"define", "function", "helper", "method"})
                if re.search(r"\bimport\b", code_text):
                    code_words.add("import")
                if re.search(r"\bNone\b|\bnull\b", code_text):
                    code_words.update({"none", "null", "missing", "empty"})

                # Exact containment ratio of comment content words in adjacent code semantics
                matched = sum(
                    1 for cw in c_words
                    if cw in code_words or any(cw.startswith(kw) or kw.startswith(cw) for kw in code_words if len(kw) >= 4)
                )
                ratio = matched / len(c_words)
                if ratio >= overlap_threshold and (NARRATOR_VERB_RE.match(comment_body) or ratio >= 0.75):
                    findings.append(
                        SlopFinding(
                            rule_id="SLOP-003",
                            severity=SlopSeverity.SLOP,
                            title="Narrator comment restates the next line",
                            message=(
                                f"Comment `{comment_body}` mirrors {ratio:.0%} of the tokens in the line right beneath it."
                            ),
                            file_path=fdiff.path,
                            line=line.new_lineno or hunk.primary_line,
                            evidence=f"{line.content.strip()}  |  {next_code.content.strip()}",
                            remediation="Delete narrator comments or explain why the line exists (invariant, bug workaround, constraint).",
                        )
                    )
    return findings


def _detect_weakened_guards(files: List[FileDiff]) -> List[SlopFinding]:
    findings: List[SlopFinding] = []
    for fdiff in files:
        if fdiff.is_docs:
            continue

        for hunk in fdiff.hunks:
            adds = [(ln.new_lineno or hunk.primary_line, ln.content) for ln in hunk.lines if ln.kind == "add"]
            dels = [(ln.old_lineno or hunk.primary_line, ln.content) for ln in hunk.lines if ln.kind == "del"]

            # 1) Test assertion weakening or skipped tests
            if fdiff.is_test:
                for lineno, content in adds:
                    if TEST_SKIP_RE.search(content):
                        findings.append(
                            SlopFinding(
                                rule_id="SLOP-004",
                                severity=SlopSeverity.HIGH_RISK,
                                title="Test skipped or trivially asserted",
                                message="Added test skip marker or tautological `assert True` weakens verification.",
                                file_path=fdiff.path,
                                line=lineno,
                                evidence=content.strip(),
                                remediation="Restore real behavioral assertions or document a tracked issue for temporary skips.",
                            )
                        )
                del_asserts = sum(1 for _, c in dels if TEST_ASSERT_RE.search(c))
                add_asserts = sum(
                    1 for _, c in adds
                    if TEST_ASSERT_RE.search(c) and not re.search(r"\bassert\s+True\b", c)
                )
                if del_asserts > add_asserts:
                    first_del = next((ln for ln, c in dels if TEST_ASSERT_RE.search(c)), hunk.primary_line)
                    findings.append(
                        SlopFinding(
                            rule_id="SLOP-004",
                            severity=SlopSeverity.HIGH_RISK,
                            title="Test assertions removed",
                            message=f"Removed {del_asserts} assertion(s) and added only {add_asserts} in test delta.",
                            file_path=fdiff.path,
                            line=first_del,
                            evidence=f"-{del_asserts} / +{add_asserts} assertions in {hunk.header}",
                            remediation="Keep or strengthen test assertions covering the modified behavior.",
                        )
                    )
                continue

            # 2) Bare except / swallowed Exception: pass or return True/None
            for i, (lineno, content) in enumerate(adds):
                stripped = content.strip()
                if re.match(r"^except\s*:\s*$", stripped) or re.match(
                    r"^except\s+(?:Base)?Exception(?:\s+as\s+\w+)?\s*:\s*$", stripped
                ):
                    next_stmt = adds[i + 1][1].strip() if i + 1 < len(adds) else ""
                    if next_stmt in {"pass", "return None", "return True", "continue"} or stripped.endswith(": pass"):
                        findings.append(
                            SlopFinding(
                                rule_id="SLOP-004",
                                severity=SlopSeverity.HIGH_RISK,
                                title="Swallowed exception hides failures",
                                message=f"`{stripped}` followed by `{next_stmt or 'pass'}` silences runtime and security errors.",
                                file_path=fdiff.path,
                                line=lineno,
                                evidence=f"{stripped}  {next_stmt}".strip(),
                                remediation="Catch a narrow exception type, log or surface the failure, and fail closed.",
                            )
                        )
                    elif re.match(r"^except\s*:\s*$", stripped):
                        findings.append(
                            SlopFinding(
                                rule_id="SLOP-004",
                                severity=SlopSeverity.HIGH_RISK,
                                title="Bare except clause added",
                                message="Bare `except:` catches KeyboardInterrupt, SystemExit, and bugs indiscriminately.",
                                file_path=fdiff.path,
                                line=lineno,
                                evidence=stripped,
                                remediation="Catch the specific expected exception class instead.",
                            )
                        )
                elif re.match(r"^except(?:\s+(?:Base)?Exception(?:\s+as\s+\w+)?)?\s*:\s*(?:pass|return\s+None|return\s+True)\b", stripped):
                    findings.append(
                        SlopFinding(
                            rule_id="SLOP-004",
                            severity=SlopSeverity.HIGH_RISK,
                            title="Swallowed exception hides failures",
                            message="Single-line exception handler suppresses failures silently.",
                            file_path=fdiff.path,
                            line=lineno,
                            evidence=stripped,
                            remediation="Handle only expected exceptions and fail closed on auth or integrity errors.",
                        )
                    )

                # 3) Dangerous permissive flags
                for pat, label, rem in DANGEROUS_ADD_PATTERNS:
                    if pat.search(content):
                        findings.append(
                            SlopFinding(
                                rule_id="SLOP-004",
                                severity=SlopSeverity.HIGH_RISK,
                                title=label,
                                message=f"Added line introduces weakened security configuration: {label}.",
                                file_path=fdiff.path,
                                line=lineno,
                                evidence=stripped,
                                remediation=rem,
                            )
                        )

            # 4) Removed guard checks without replacement guard in same hunk
            if not fdiff.is_config:
                removed_guards = [(ln, c.strip()) for ln, c in dels if GUARD_LINE_RE.search(c)]
                added_guards = [c.strip() for _, c in adds if GUARD_LINE_RE.search(c)]
                # Check each removed guard line that has no close replacement
                added_tokens_all = _split_identifier_tokens("\n".join(added_guards))
                for lineno, rline in removed_guards:
                    # Skip lines that are simply docstring/comment text
                    if is_comment_or_blank(rline):
                        continue
                    rtoks = _split_identifier_tokens(rline)
                    # Determine whether a matching guard still exists in added lines
                    replaced = False
                    if rline.strip() in added_guards:
                        replaced = True
                    elif rtoks and added_guards:
                        # Allow guard refactor when majority of tokens (including key check terms) remain in added guards
                        overlap = len(rtoks & added_tokens_all) / len(rtoks)
                        if overlap >= 0.60 and (("401" in rline) == any("401" in a for a in added_guards)) and (("403" in rline) == any("403" in a for a in added_guards)):
                            replaced = True
                    if not replaced and re.search(
                        r"(\bif\s+not\b|\braise\b|\bassert\b|\b401\b|\b403\b|\bexp\b|\bexpired\b|\bverify_|\bcompare_digest\b|\bUnauthorized\b|\bForbidden\b)",
                        rline,
                        re.I,
                    ):
                        # Collapse consecutive pairs like `if ...` + `raise 401` into crisp findings
                        findings.append(
                            SlopFinding(
                                rule_id="SLOP-004",
                                severity=SlopSeverity.HIGH_RISK,
                                title="Guard or auth check removed",
                                message="Removed validation, expiry, or error-raising guard with no matching replacement in this hunk.",
                                file_path=fdiff.path,
                                line=lineno,
                                evidence=f"- {rline}",
                                remediation="Restore the guard or explicitly verify and test why removing it is safe.",
                            )
                        )
    return findings


def _detect_untested_core(files: List[FileDiff], risk_threshold: int) -> List[SlopFinding]:
    test_files = [f for f in files if f.is_test and f.total_churn > 0]
    risky_hunks: List[Tuple[FileDiff, DiffHunk]] = []
    for fdiff in files:
        if fdiff.is_test or fdiff.is_docs or fdiff.is_config:
            continue
        for hunk in fdiff.hunks:
            if hunk.category == HunkCategory.BEHAVIORAL_CORE and hunk.risk_score >= risk_threshold:
                risky_hunks.append((fdiff, hunk))

    if not risky_hunks:
        return []

    if not test_files:
        top_f, top_h = max(risky_hunks, key=lambda pair: pair[1].risk_score)
        unique_files = sorted({f.path for f, _ in risky_hunks})
        return [
            SlopFinding(
                rule_id="SLOP-005",
                severity=SlopSeverity.UNTESTED_CORE,
                title="Test-free behavioral risk hunks",
                message=(
                    f"{len(risky_hunks)} behavioral hunk(s) across {len(unique_files)} file(s) "
                    f"score >= {risk_threshold} risk with zero test delta in this diff."
                ),
                file_path=top_f.path,
                line=top_h.primary_line,
                evidence=", ".join(unique_files[:5]),
                remediation="Add targeted unit tests asserting both happy-path and rejected/failure paths.",
            )
        ]

    # Even if tests exist, check whether any risky file has zero stem/symbol mention in test diffs
    all_test_text = "\n".join(
        f"{tf.path}\n" + "\n".join(ln.content for h in tf.hunks for ln in h.lines)
        for tf in test_files
    ).lower()
    uncovered: List[Tuple[FileDiff, DiffHunk]] = []
    for fdiff, hunk in risky_hunks:
        stem = PurePosixPath(fdiff.path).stem.lower()
        def_names = {d.lower() for d in _file_def_names(fdiff)}
        if stem not in all_test_text and not any(d in all_test_text for d in def_names):
            uncovered.append((fdiff, hunk))

    if uncovered:
        top_f, top_h = max(uncovered, key=lambda pair: pair[1].risk_score)
        unique_files = sorted({f.path for f, _ in uncovered})
        return [
            SlopFinding(
                rule_id="SLOP-005",
                severity=SlopSeverity.UNTESTED_CORE,
                title="Risky core module lacks matching test delta",
                message=(
                    f"Tests changed elsewhere, but {len(unique_files)} risky module(s) "
                    "have no matching module or symbol reference in the test diff."
                ),
                file_path=top_f.path,
                line=top_h.primary_line,
                evidence=", ".join(unique_files[:5]),
                remediation="Add test assertions directly exercising the changed risky module.",
            )
        ]
    return []


def _detect_issue_drift(
    files: List[FileDiff],
    issue_keywords: List[str],
    min_drift_lines: int,
) -> List[SlopFinding]:
    if not issue_keywords:
        return []
    kw_set = set(issue_keywords)
    code_files = [
        f for f in files
        if not f.is_test and not f.is_docs and not f.is_config and f.total_churn > 0
    ]
    matched_tokens: Set[str] = set()
    for fdiff in code_files:
        ftoks = _file_tokens(fdiff)
        if ftoks & kw_set:
            matched_tokens.update(ftoks)

    findings: List[SlopFinding] = []
    for fdiff in code_files:
        if fdiff.total_churn < min_drift_lines:
            continue
        ftoks = _file_tokens(fdiff)
        if not (ftoks & kw_set) and not (ftoks & matched_tokens):
            findings.append(
                SlopFinding(
                    rule_id="SLOP-006",
                    severity=SlopSeverity.SLOP,
                    title="Issue-to-diff drift",
                    message=(
                        f"{fdiff.path} changes {fdiff.total_churn} line(s) with zero keyword "
                        "or symbol overlap with the stated issue."
                    ),
                    file_path=fdiff.path,
                    line=fdiff.hunks[0].primary_line if fdiff.hunks else 1,
                    evidence=f"Issue keywords: {', '.join(issue_keywords[:8])}",
                    remediation="Drop out-of-scope edits or update the issue description if this change is truly required.",
                )
            )
    return findings


def detect_slop_and_risks(
    files: List[FileDiff],
    issue_text: str = "",
    config: Optional[Dict[str, object]] = None,
) -> Tuple[List[SlopFinding], List[str]]:
    """Run all 6 deterministic forensics detectors and return (findings, issue_keywords)."""
    cfg = dict(DEFAULT_CONFIG)
    if config:
        cfg.update(config)

    issue_keywords = extract_issue_keywords(issue_text)
    max_unrelated = float(cfg.get("max_unrelated_churn_ratio", 0.40))
    untested_thresh = int(cfg.get("untested_risk_threshold", 35))
    min_drift = int(cfg.get("min_drift_lines", 4))
    narrator_overlap = float(cfg.get("narrator_overlap_threshold", 0.60))

    findings: List[SlopFinding] = []
    findings.extend(_detect_weakened_guards(files))
    findings.extend(_detect_untested_core(files, untested_thresh))
    findings.extend(_detect_unrelated_churn(files, set(issue_keywords), max_unrelated))
    findings.extend(_detect_hollow_wrappers(files))
    findings.extend(_detect_narrator_comments(files, narrator_overlap))
    findings.extend(_detect_issue_drift(files, issue_keywords, min_drift))

    # Deduplicate identical (rule_id, file_path, line, title) findings while keeping order
    seen: Set[Tuple[str, str, int, str]] = set()
    unique: List[SlopFinding] = []
    for item in findings:
        key = (item.rule_id, item.file_path, item.line, item.title)
        if key not in seen:
            seen.add(key)
            unique.append(item)

    severity_rank = {
        SlopSeverity.HIGH_RISK: 0,
        SlopSeverity.UNTESTED_CORE: 1,
        SlopSeverity.SLOP: 2,
        SlopSeverity.INFO: 3,
    }
    unique.sort(key=lambda f: (severity_rank[f.severity], f.rule_id, f.file_path, f.line))
    return unique, issue_keywords

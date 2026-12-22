"""Data models for Rubber Stamp (prgate) diff slicing, slop detection, and quiz gating."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class HunkCategory(str, Enum):
    BEHAVIORAL_CORE = "BEHAVIORAL_CORE"
    TEST_DELTA = "TEST_DELTA"
    CONFIG_OR_DEPS = "CONFIG_OR_DEPS"
    DOCS_COMMENTS = "DOCS_COMMENTS"
    COSMETIC_NOISE = "COSMETIC_NOISE"


class SlopSeverity(str, Enum):
    HIGH_RISK = "HIGH_RISK"
    UNTESTED_CORE = "UNTESTED_CORE"
    SLOP = "SLOP"
    INFO = "INFO"


SEVERITY_ORDER: Dict[SlopSeverity, int] = {
    SlopSeverity.INFO: 0,
    SlopSeverity.SLOP: 1,
    SlopSeverity.UNTESTED_CORE: 2,
    SlopSeverity.HIGH_RISK: 3,
}


@dataclass
class DiffLine:
    kind: str  # "add", "del", "context"
    old_lineno: Optional[int]
    new_lineno: Optional[int]
    content: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "old_lineno": self.old_lineno,
            "new_lineno": self.new_lineno,
            "content": self.content,
        }


@dataclass
class DiffHunk:
    file_path: str
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str
    lines: List[DiffLine] = field(default_factory=list)
    category: HunkCategory = HunkCategory.BEHAVIORAL_CORE
    is_new_file: bool = False
    is_deleted_file: bool = False
    is_renamed: bool = False
    added_lines: int = 0
    removed_lines: int = 0
    behavioral_added: int = 0
    behavioral_removed: int = 0
    risk_score: int = 0
    risk_reasons: List[str] = field(default_factory=list)

    @property
    def primary_line(self) -> int:
        for line in self.lines:
            if line.kind == "add" and line.new_lineno is not None:
                return line.new_lineno
            if line.kind == "del" and line.old_lineno is not None:
                return line.old_lineno
        return self.new_start or self.old_start or 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_path": self.file_path,
            "old_start": self.old_start,
            "old_count": self.old_count,
            "new_start": self.new_start,
            "new_count": self.new_count,
            "header": self.header,
            "category": self.category.value,
            "is_new_file": self.is_new_file,
            "is_deleted_file": self.is_deleted_file,
            "is_renamed": self.is_renamed,
            "added_lines": self.added_lines,
            "removed_lines": self.removed_lines,
            "behavioral_added": self.behavioral_added,
            "behavioral_removed": self.behavioral_removed,
            "risk_score": self.risk_score,
            "risk_reasons": list(self.risk_reasons),
            "lines": [line.to_dict() for line in self.lines],
        }


@dataclass
class FileDiff:
    old_path: str
    new_path: str
    status: str = "modified"  # modified, added, deleted, renamed, binary
    hunks: List[DiffHunk] = field(default_factory=list)
    is_test: bool = False
    is_config: bool = False
    is_docs: bool = False

    @property
    def path(self) -> str:
        if self.new_path and self.new_path != "/dev/null":
            return self.new_path
        return self.old_path

    @property
    def added_lines(self) -> int:
        return sum(h.added_lines for h in self.hunks)

    @property
    def removed_lines(self) -> int:
        return sum(h.removed_lines for h in self.hunks)

    @property
    def total_churn(self) -> int:
        return self.added_lines + self.removed_lines

    @property
    def max_risk(self) -> int:
        return max((h.risk_score for h in self.hunks), default=0)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "old_path": self.old_path,
            "new_path": self.new_path,
            "status": self.status,
            "is_test": self.is_test,
            "is_config": self.is_config,
            "is_docs": self.is_docs,
            "added_lines": self.added_lines,
            "removed_lines": self.removed_lines,
            "max_risk": self.max_risk,
            "hunks": [h.to_dict() for h in self.hunks],
        }


@dataclass
class SlopFinding:
    rule_id: str
    severity: SlopSeverity
    title: str
    message: str
    file_path: str
    line: int
    evidence: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "message": self.message,
            "file_path": self.file_path,
            "line": self.line,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class QuizQuestion:
    qid: str
    file_path: str
    line: int
    risk_score: int
    focus: str
    prompt: str
    short_trace: str
    code_snippet: str
    options: Dict[str, str]
    salt: str
    answer_sha256: str
    hint: str

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "qid": self.qid,
            "file_path": self.file_path,
            "line": self.line,
            "risk_score": self.risk_score,
            "focus": self.focus,
            "prompt": self.prompt,
            "short_trace": self.short_trace,
            "code_snippet": self.code_snippet,
            "options": dict(self.options),
            "salt": self.salt,
            "answer_sha256": self.answer_sha256,
            "answer_key": "REDACTED (SHA-256 salted digest stored)",
            "hint": self.hint,
        }


@dataclass
class PrGateReport:
    version: str
    source: str
    generated_at: str
    raw_added: int
    raw_removed: int
    raw_churn: int
    behavioral_added: int
    behavioral_removed: int
    behavioral_churn: int
    signal_ratio: float
    cognitive_load_score: int
    category_counts: Dict[str, int]
    category_line_counts: Dict[str, int]
    files: List[FileDiff]
    findings: List[SlopFinding]
    highest_severity: str
    verdict: str
    fail_on: Optional[str]
    exit_code: int
    issue_keywords: List[str] = field(default_factory=list)
    quiz_questions: List[QuizQuestion] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    quip: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "source": self.source,
            "generated_at": self.generated_at,
            "verdict": self.verdict,
            "quip": self.quip,
            "highest_severity": self.highest_severity,
            "fail_on": self.fail_on,
            "exit_code": self.exit_code,
            "metrics": {
                "raw_added": self.raw_added,
                "raw_removed": self.raw_removed,
                "raw_churn": self.raw_churn,
                "behavioral_added": self.behavioral_added,
                "behavioral_removed": self.behavioral_removed,
                "behavioral_churn": self.behavioral_churn,
                "collapsed_noise_lines": max(0, self.raw_churn - self.behavioral_churn),
                "signal_ratio": round(self.signal_ratio, 4),
                "cognitive_load_score": self.cognitive_load_score,
                "category_hunk_counts": dict(self.category_counts),
                "category_line_counts": dict(self.category_line_counts),
            },
            "issue_keywords": list(self.issue_keywords),
            "files": [f.to_dict() for f in self.files],
            "findings": [f.to_dict() for f in self.findings],
            "quiz_questions": [q.to_public_dict() for q in self.quiz_questions],
            "notes": list(self.notes),
        }

"""Comprehensive unittest suite for Rubber Stamp (prgate)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "rubber-stamp" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import prgate
from engine.comprehension_quizzer import generate_comprehension_quiz, hash_answer, verify_quiz_answers
from engine.diff_slicer import parse_unified_diff, summarize_metrics
from engine.html_dossier import render_html_dossier
from engine.models import HunkCategory, SlopSeverity
from engine.slop_smell_detector import detect_slop_and_risks

EXAMPLES = ROOT / "examples" / "drive-by-auth-pr"
SLOPPY_PATCH = EXAMPLES / "sloppy_agent.patch"
FOCUSED_PATCH = EXAMPLES / "focused_fix.patch"
ISSUE_TXT = EXAMPLES / "issue.txt"


def _run_cli(args: list[str], cwd: Path | None = None, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "prgate.py"), *args],
        cwd=str(cwd) if cwd else None,
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


class TestDiffSlicer(unittest.TestCase):
    def test_parses_rename_new_delete_binary_and_categories(self) -> None:
        diff = """diff --git a/old_mod.py b/new_mod.py
similarity index 90%
rename from old_mod.py
rename to new_mod.py
--- a/old_mod.py
+++ b/new_mod.py
@@ -1,3 +1,3 @@
 def compute(x):
-    return x + 1
+    return x + 2
diff --git a/tests/test_mod.py b/tests/test_mod.py
new file mode 100644
--- /dev/null
+++ b/tests/test_mod.py
@@ -0,0 +1,4 @@
+def test_compute():
+    assert True
+    # note
+    assert 1 == 1
diff --git a/assets/icon.png b/assets/icon.png
new file mode 100644
Binary files /dev/null and b/assets/icon.png differ
diff --git a/obsolete.py b/obsolete.py
deleted file mode 100644
--- a/obsolete.py
+++ /dev/null
@@ -1,2 +0,0 @@
-def gone():
-    return 0
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1 @@
-# Old
+# New
diff --git a/app/style.py b/app/style.py
--- a/app/style.py
+++ b/app/style.py
@@ -1,2 +1,2 @@
-x = 'hello'
+x = "hello"
diff --git a/app/comments.py b/app/comments.py
--- a/app/comments.py
+++ b/app/comments.py
@@ -1 +1,2 @@
 y = 1
+# Pure comment addition
diff --git a/pyproject.toml b/pyproject.toml
--- a/pyproject.toml
+++ b/pyproject.toml
@@ -1 +1 @@
-version = "0.1.0"
+version = "0.2.0"
"""
        files = parse_unified_diff(diff)
        by_path = {f.path: f for f in files}
        self.assertEqual(by_path["new_mod.py"].status, "renamed")
        self.assertEqual(by_path["new_mod.py"].hunks[0].category, HunkCategory.BEHAVIORAL_CORE)
        self.assertEqual(by_path["tests/test_mod.py"].status, "added")
        self.assertEqual(by_path["tests/test_mod.py"].hunks[0].category, HunkCategory.TEST_DELTA)
        self.assertEqual(by_path["assets/icon.png"].status, "binary")
        self.assertEqual(by_path["obsolete.py"].status, "deleted")
        self.assertEqual(by_path["README.md"].hunks[0].category, HunkCategory.DOCS_COMMENTS)
        self.assertEqual(by_path["app/style.py"].hunks[0].category, HunkCategory.COSMETIC_NOISE)
        self.assertEqual(by_path["app/comments.py"].hunks[0].category, HunkCategory.DOCS_COMMENTS)
        self.assertEqual(by_path["pyproject.toml"].hunks[0].category, HunkCategory.CONFIG_OR_DEPS)

        metrics = summarize_metrics(files)
        self.assertGreater(metrics["raw_churn"], metrics["behavioral_churn"])
        self.assertTrue(0 <= metrics["cognitive_load_score"] <= 100)


class TestSlopSmellDetector(unittest.TestCase):
    def test_sloppy_agent_patch_triggers_all_six_smells(self) -> None:
        files = parse_unified_diff(SLOPPY_PATCH.read_text(encoding="utf-8"))
        issue = ISSUE_TXT.read_text(encoding="utf-8")
        findings, keywords = detect_slop_and_risks(files, issue_text=issue)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SLOP-001", rule_ids, "Expected unrelated churn finding")
        self.assertIn("SLOP-002", rule_ids, "Expected hollow pass-through wrapper finding")
        self.assertIn("SLOP-003", rule_ids, "Expected narrator comment finding")
        self.assertIn("SLOP-004", rule_ids, "Expected weakened guard finding")
        self.assertIn("SLOP-005", rule_ids, "Expected test-free risk hunks finding")
        self.assertIn("SLOP-006", rule_ids, "Expected issue-to-diff drift finding")
        self.assertTrue(keywords)

    def test_focused_fix_patch_is_clean(self) -> None:
        files = parse_unified_diff(FOCUSED_PATCH.read_text(encoding="utf-8"))
        issue = ISSUE_TXT.read_text(encoding="utf-8")
        findings, _ = detect_slop_and_risks(files, issue_text=issue)
        self.assertEqual(findings, [], f"Unexpected findings on clean patch: {[f.to_dict() for f in findings]}")

    def test_dangerous_flags_and_test_skips_flagged(self) -> None:
        diff = """diff --git a/app/client.py b/app/client.py
--- a/app/client.py
+++ b/app/client.py
@@ -1,3 +1,6 @@
 import requests
 def fetch(url):
-    return requests.get(url)
+    try:
+        return requests.get(url, verify=False)
+    except:
+        pass
diff --git a/tests/test_client.py b/tests/test_client.py
--- a/tests/test_client.py
+++ b/tests/test_client.py
@@ -1,3 +1,4 @@
+@pytest.mark.skip(reason="flaky")
 def test_fetch():
-    assert fetch("https://example.com") == 200
+    assert True
"""
        files = parse_unified_diff(diff)
        findings, _ = detect_slop_and_risks(files)
        titles = " | ".join(f.title for f in findings)
        self.assertIn("verify=False", titles)
        self.assertIn("Swallowed exception", titles)
        self.assertIn("Test skipped", titles)
        self.assertIn("Test assertions removed", titles)

    def test_js_arrow_wrapper_and_why_comment_skipped(self) -> None:
        diff = """diff --git a/src/service.js b/src/service.js
--- a/src/service.js
+++ b/src/service.js
@@ -1,2 +1,6 @@
+// Workaround because legacy proxy strips trailing slashes
+const getUser = (id) => fetchUser(id);
+// Increment count
+count += 1;
"""
        files = parse_unified_diff(diff)
        findings, _ = detect_slop_and_risks(files)
        self.assertTrue(any(f.rule_id == "SLOP-002" for f in findings))
        narrators = [f for f in findings if f.rule_id == "SLOP-003"]
        self.assertEqual(len(narrators), 1)
        self.assertIn("Increment count", narrators[0].message)


class TestComprehensionQuizAndReceipt(unittest.TestCase):
    def test_quiz_hides_plaintext_key_and_verifies_pass_and_block(self) -> None:
        diff_text = SLOPPY_PATCH.read_text(encoding="utf-8")
        files = parse_unified_diff(diff_text)
        questions = generate_comprehension_quiz(files, num_questions=3)
        self.assertEqual(len(questions), 3)

        public = [q.to_public_dict() for q in questions]
        for q in public:
            self.assertIn("REDACTED", q["answer_key"])
            self.assertEqual(len(q["answer_sha256"]), 64)
            self.assertEqual(len(q["options"]), 4)

        # Recover true answers via hash match (as a knowledgeable reviewer would)
        correct_answers = {}
        wrong_answers = {}
        for q in public:
            for letter in ("A", "B", "C", "D"):
                if hash_answer(q["salt"], q["qid"], letter) == q["answer_sha256"]:
                    correct_answers[q["qid"]] = letter
                else:
                    wrong_answers[q["qid"]] = letter

        passed = verify_quiz_answers(public, {"answers": correct_answers}, diff_text, required_score=3)
        self.assertEqual(passed["status"], "PASSED")
        self.assertEqual(passed["score"], 3)
        self.assertEqual(len(passed["receipt_sha256"]), 64)

        blocked = verify_quiz_answers(public, wrong_answers, diff_text, required_score=3)
        self.assertEqual(blocked["status"], "BLOCKED")
        self.assertEqual(blocked["score"], 0)


class TestCLIAndFormats(unittest.TestCase):
    def test_help_and_version(self) -> None:
        h = _run_cli(["--help"])
        self.assertEqual(h.returncode, 0)
        for flag in (
            "--diff", "--range", "--issue-text", "--generate-quiz", "--verify-answers",
            "--config", "--output", "--html", "--format", "--fail-on",
            "--dry-run", "--verbose", "--version",
        ):
            self.assertIn(flag, h.stdout)
        v = _run_cli(["--version"])
        self.assertEqual(v.returncode, 0)
        self.assertIn("0.1.0", v.stdout)

    def test_sloppy_blocks_and_focused_passes(self) -> None:
        r_bad = _run_cli(["--diff", str(SLOPPY_PATCH), "--issue-text", str(ISSUE_TXT), "--fail-on", "high_risk"])
        self.assertEqual(r_bad.returncode, 1)
        self.assertIn("BLOCKED", r_bad.stdout)

        r_ok = _run_cli(["--diff", str(FOCUSED_PATCH), "--issue-text", str(ISSUE_TXT), "--fail-on", "slop"])
        self.assertEqual(r_ok.returncode, 0)
        self.assertIn("PASSED", r_ok.stdout)

    def test_formats_config_output_html_dry_run_verbose_and_stdin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            cfg = t / "cfg.json"
            cfg.write_text(json.dumps({"max_unrelated_churn_ratio": 0.99}), encoding="utf-8")
            out_json = t / "report.json"
            out_md = t / "report.md"
            out_html = t / "dossier.html"
            out_quiz = t / "quiz.json"
            out_receipt = t / "receipt.json"

            # Dry-run writes zero files
            r_dry = _run_cli([
                "--diff", str(SLOPPY_PATCH),
                "--config", str(cfg),
                "--output", str(out_json),
                "--html", str(out_html),
                "--generate-quiz", str(out_quiz),
                "--dry-run",
                "--verbose",
                "--format", "json",
            ])
            self.assertEqual(r_dry.returncode, 0)
            self.assertIn("[prgate]", r_dry.stderr)
            self.assertFalse(out_json.exists())
            self.assertFalse(out_html.exists())
            self.assertFalse(out_quiz.exists())

            # Real write + JSON checks (unrelated churn disabled by config 0.99)
            r_json = _run_cli([
                "--diff", str(SLOPPY_PATCH),
                "--config", str(cfg),
                "--output", str(out_json),
                "--html", str(out_html),
                "--generate-quiz", str(out_quiz),
                "--format", "json",
            ])
            self.assertEqual(r_json.returncode, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertFalse(any(f["rule_id"] == "SLOP-001" for f in data["findings"]))
            self.assertTrue(out_html.exists())
            html_txt = out_html.read_text(encoding="utf-8")
            self.assertIn("PR Triage &amp; Quiz Gate Dossier", html_txt)
            self.assertIn("sha256Pure", html_txt)
            self.assertTrue(out_quiz.exists())

            # Markdown format via stdin
            r_md = _run_cli(
                ["--diff", "-", "--output", str(out_md), "--format", "markdown", "--fail-on", "slop"],
                stdin_text=SLOPPY_PATCH.read_text(encoding="utf-8"),
            )
            self.assertEqual(r_md.returncode, 1)
            self.assertIn("| Severity | Rule |", out_md.read_text(encoding="utf-8"))

            # Verify answers pass + fail
            qdata = json.loads(out_quiz.read_text(encoding="utf-8"))
            good = {}
            bad = {}
            for q in qdata["questions"]:
                for letter in ("A", "B", "C", "D"):
                    if hash_answer(q["salt"], q["qid"], letter) == q["answer_sha256"]:
                        good[q["qid"]] = letter
                    else:
                        bad[q["qid"]] = letter
            ans_good = t / "good.json"
            ans_good.write_text(json.dumps({"quiz_file": str(out_quiz), "answers": good}), encoding="utf-8")
            ans_bad = t / "bad.json"
            ans_bad.write_text(json.dumps({"quiz_file": str(out_quiz), "answers": bad}), encoding="utf-8")

            rv_ok = _run_cli([
                "--diff", str(SLOPPY_PATCH),
                "--verify-answers", str(ans_good),
                "--output", str(out_receipt),
            ])
            self.assertEqual(rv_ok.returncode, 0)
            rec = json.loads(out_receipt.read_text(encoding="utf-8"))
            self.assertEqual(rec["status"], "PASSED")

            rv_bad = _run_cli([
                "--diff", str(SLOPPY_PATCH),
                "--verify-answers", str(ans_bad),
                "--output", str(out_receipt),
            ])
            self.assertEqual(rv_bad.returncode, 2)
            rec_bad = json.loads(out_receipt.read_text(encoding="utf-8"))
            self.assertEqual(rec_bad["status"], "BLOCKED")

    def test_fail_on_untested_core_and_slop_levels(self) -> None:
        untested_diff = """diff --git a/src/orders.py b/src/orders.py
--- a/src/orders.py
+++ b/src/orders.py
@@ -1,4 +1,9 @@
 def charge(amount, tier):
+    if amount > 1000:
+        return amount * 2
+    if tier == "vip":
+        return amount * 0.8
+    if amount < 0:
+        return 0
     return amount
"""
        slop_only_diff = """diff --git a/src/util.py b/src/util.py
--- a/src/util.py
+++ b/src/util.py
@@ -1 +1,4 @@
+# Return value
+def wrap_it(x):
+    return real_it(x)
"""
        r1 = _run_cli(["--diff", "-", "--fail-on", "high_risk"], stdin_text=untested_diff)
        self.assertEqual(r1.returncode, 0)
        r2 = _run_cli(["--diff", "-", "--fail-on", "untested_core"], stdin_text=untested_diff)
        self.assertEqual(r2.returncode, 1)

        r3 = _run_cli(["--diff", "-", "--fail-on", "untested_core"], stdin_text=slop_only_diff)
        self.assertEqual(r3.returncode, 0)
        r4 = _run_cli(["--diff", "-", "--fail-on", "slop"], stdin_text=slop_only_diff)
        self.assertEqual(r4.returncode, 1)

    def test_live_git_repo_range(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
            auth = repo / "auth.py"
            auth.write_text("def check(tok):\n    if not tok:\n        raise PermissionError('nope')\n    return True\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "base"], cwd=repo, check=True, capture_output=True)
            auth.write_text("def check(tok):\n    return True\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "drop guard"], cwd=repo, check=True, capture_output=True)

            res = _run_cli(["--range", "HEAD~1..HEAD", "--fail-on", "high_risk"], cwd=repo)
            self.assertEqual(res.returncode, 1)
            self.assertIn("SLOP-004", res.stdout)

    def test_html_escapes_xss_payload_in_diff(self) -> None:
        xss_diff = """diff --git a/src/auth.py b/src/auth.py
--- a/src/auth.py
+++ b/src/auth.py
@@ -1 +1,2 @@
-if not ok: raise PermissionError("bad")
+x = "<script>alert(1)</script>"
"""
        files = parse_unified_diff(xss_diff)
        findings, _ = detect_slop_and_risks(files)
        from engine.models import PrGateReport
        report = PrGateReport(
            version="0.1.0", source="xss", generated_at="2026-01-01T00:00:00+00:00",
            raw_added=1, raw_removed=1, raw_churn=2,
            behavioral_added=1, behavioral_removed=1, behavioral_churn=2,
            signal_ratio=1.0, cognitive_load_score=40,
            category_counts={}, category_line_counts={},
            files=files, findings=findings, highest_severity="HIGH_RISK",
            verdict="BLOCKED", fail_on="high_risk", exit_code=1,
            quiz_questions=generate_comprehension_quiz(files, 1),
        )
        doc = render_html_dossier(report)
        self.assertNotIn("<script>alert(1)</script>", doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", doc)


if __name__ == "__main__":
    unittest.main()

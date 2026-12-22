"""Unit tests for scripts/post_pr_comment.py (HTTP mocked, no network)."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("post_pr_comment", ROOT / "scripts" / "post_pr_comment.py")
poster = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = poster
_spec.loader.exec_module(poster)


class FakeResponse(io.BytesIO):
    def __init__(self, payload, headers=None):
        super().__init__(json.dumps(payload).encode("utf-8"))
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class RecordingOpener:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return self.responses.pop(0)


class TestPostOrUpdate(unittest.TestCase):
    def test_creates_comment_with_marker_when_none_exists(self):
        opener = RecordingOpener([FakeResponse([]), FakeResponse({"id": 1})])
        action = poster.post_or_update("## Report", "o/r", 7, "tok", opener=opener)
        self.assertEqual(action, "created")
        self.assertEqual([r.get_method() for r in opener.requests], ["GET", "POST"])
        self.assertTrue(opener.requests[1].full_url.endswith("/repos/o/r/issues/7/comments"))
        body = json.loads(opener.requests[1].data)["body"]
        self.assertTrue(body.startswith(poster.MARKER))
        self.assertIn("## Report", body)
        self.assertEqual(opener.requests[1].get_header("Authorization"), "Bearer tok")

    def test_updates_existing_marked_comment_across_pages(self):
        page2 = "https://api.github.com/repos/o/r/issues/7/comments?page=2"
        opener = RecordingOpener([
            FakeResponse([{"id": 1, "body": "unrelated"}], {"Link": f'<{page2}>; rel="next"'}),
            FakeResponse([{"id": 42, "body": poster.MARKER + " old"}]),
            FakeResponse({"id": 42}),
        ])
        action = poster.post_or_update("new", "o/r", 7, "tok", opener=opener)
        self.assertEqual(action, "updated")
        self.assertEqual([r.get_method() for r in opener.requests], ["GET", "GET", "PATCH"])
        self.assertTrue(opener.requests[2].full_url.endswith("/repos/o/r/issues/comments/42"))

    def test_marker_is_not_duplicated(self):
        self.assertEqual(poster.with_marker(poster.MARKER + "\nhi").count(poster.MARKER), 1)


class TestMainSoftFailure(unittest.TestCase):
    def test_missing_token_never_fails(self):
        self.assertEqual(poster.main(["--repo", "o/r", "--pr", "7"], env={}), 0)
        self.assertEqual(poster.main(["--repo", "o/r", "--pr", "7", "--strict"], env={}), 1)

    def test_read_only_token_never_fails(self):
        def forbidden(request):
            raise HTTPError(request.full_url, 403, "Forbidden", {}, None)

        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as fh:
            fh.write("## Report")
            report = fh.name
        env = {"GH_TOKEN": "tok", "GITHUB_REPOSITORY": "o/r"}
        self.assertEqual(poster.main(["--report", report, "--pr", "7"], env=env, opener=forbidden), 0)
        self.assertEqual(poster.main(["--report", report, "--pr", "7", "--strict"], env=env, opener=forbidden), 1)


if __name__ == "__main__":
    unittest.main()

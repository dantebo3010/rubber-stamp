#!/usr/bin/env python3
"""Post a prgate markdown report as a sticky GitHub PR comment.

Standard library only. A missing or read-only token (the usual case for
pull requests from forks) is a warning, not a CI failure, unless --strict
is given.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Callable, Optional
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

MARKER = "<!-- rubber-stamp-report -->"
DEFAULT_API_URL = "https://api.github.com"
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_NEXT_LINK_RE = re.compile(r'<([^>]+)>; rel="next"')


def with_marker(report: str) -> str:
    report = report.strip()
    if MARKER in report:
        return report + "\n"
    return f"{MARKER}\n{report}\n"


def _request_json(method, url, token, payload=None, opener=urlopen):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = Request(
        url,
        data=data,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with opener(request) as response:
        body = response.read().decode("utf-8")
        headers = getattr(response, "headers", {}) or {}
    return (json.loads(body) if body else None), headers


def find_sticky_comment(repo, pr_number, token, api_url=DEFAULT_API_URL, opener=urlopen):
    url = f"{api_url.rstrip('/')}/repos/{repo}/issues/{pr_number}/comments?per_page=100"
    while url:
        comments, headers = _request_json("GET", url, token, opener=opener)
        for comment in comments or []:
            if MARKER in (comment.get("body") or ""):
                return comment
        match = _NEXT_LINK_RE.search(headers.get("Link", ""))
        url = match.group(1) if match else None
    return None


def post_or_update(report, repo, pr_number, token, api_url=DEFAULT_API_URL, opener=urlopen):
    """Create the sticky comment, or update it in place. Returns the action taken."""
    body = with_marker(report)
    existing = find_sticky_comment(repo, pr_number, token, api_url, opener)
    if existing is not None:
        url = f"{api_url.rstrip('/')}/repos/{repo}/issues/comments/{existing['id']}"
        _request_json("PATCH", url, token, {"body": body}, opener=opener)
        return "updated"
    url = f"{api_url.rstrip('/')}/repos/{repo}/issues/{pr_number}/comments"
    _request_json("POST", url, token, {"body": body}, opener=opener)
    return "created"


def _pr_number_from_event(env) -> Optional[int]:
    event_path = env.get("GITHUB_EVENT_PATH")
    if not event_path:
        return None
    try:
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    number = (event.get("pull_request") or {}).get("number")
    return number if isinstance(number, int) else None


def main(argv=None, env=None, opener: Callable = urlopen) -> int:
    env = os.environ if env is None else env
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", default="-", help="Markdown report file, or - for stdin")
    parser.add_argument("--repo", default=env.get("GITHUB_REPOSITORY"), help="owner/name")
    parser.add_argument("--pr", type=int, default=None, help="Pull request number")
    parser.add_argument("--api-url", default=env.get("GITHUB_API_URL", DEFAULT_API_URL))
    parser.add_argument("--strict", action="store_true", help="Fail instead of warning when the comment cannot be posted")
    args = parser.parse_args(argv)

    token = env.get("GH_TOKEN") or env.get("GITHUB_TOKEN")
    pr_number = args.pr or _pr_number_from_event(env)
    problems = []
    if not token:
        problems.append("no GH_TOKEN/GITHUB_TOKEN available")
    if not args.repo or not _REPO_RE.match(args.repo):
        problems.append("no valid owner/name repository")
    if not pr_number or pr_number < 1:
        problems.append("no pull request number")
    if problems:
        print(f"warning: skipping PR comment: {'; '.join(problems)}", file=sys.stderr)
        return 1 if args.strict else 0

    report = sys.stdin.read() if args.report == "-" else Path(args.report).read_text(encoding="utf-8")
    try:
        action = post_or_update(report, args.repo, pr_number, token, args.api_url, opener)
    except HTTPError as exc:
        # Fork PRs get a read-only token: 401/403/404 here must not fail CI.
        print(f"warning: could not post PR comment (HTTP {exc.code})", file=sys.stderr)
        return 1 if args.strict or exc.code not in (401, 403, 404) else 0
    except URLError as exc:
        print(f"warning: could not post PR comment ({exc.reason})", file=sys.stderr)
        return 1 if args.strict else 0
    print(f"{action} sticky rubber-stamp PR comment")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

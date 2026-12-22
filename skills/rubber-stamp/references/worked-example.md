# Worked Example: Drive-By Auth PR

This repo ships two contrasting patches under `examples/drive-by-auth-pr/`:

- `issue.txt` — states a narrow bug: add a 30-second clock-skew leeway to JWT expiration checks in `src/auth/tokens.py` without weakening rejection of expired tokens.
- `sloppy_agent.patch` — typical drive-by agent patch mixing unrelated refactors, cosmetic quote churn, narrator comments, a hollow wrapper, wildcard CORS, a swallowed `except Exception: pass`, a silently removed expiry guard, and zero tests.
- `focused_fix.patch` — minimal 30-second leeway change in `src/auth/tokens.py` paired with `tests/test_tokens.py`.

## Running the sloppy patch

```bash
prgate --diff examples/drive-by-auth-pr/sloppy_agent.patch \
  --issue-text examples/drive-by-auth-pr/issue.txt \
  --generate-quiz quiz.json \
  --html dossier.html \
  --fail-on high_risk
```

Expected outcome:
- Verdict: `BLOCKED`, exit code `1`.
- Non-core cosmetic/comment churn collapses separately from the behavioral auth hunks.
- Detectors fire across all 6 rule IDs (`SLOP-001` through `SLOP-006`).
- Three grounded comprehension questions target the removed expiry guard, swallowed exception, and wildcard CORS flag.
- `quiz.json` holds SHA-256 salted answer digests with redacted plaintext keys.

## Grading answers into a receipt

```bash
prgate --diff examples/drive-by-auth-pr/sloppy_agent.patch \
  --verify-answers examples/drive-by-auth-pr/answers_passing.json \
  --output COMPREHENSION_RECEIPT.json
```

Expected outcome:
- Verdict: `PASSED (3/3)`.
- Writes `COMPREHENSION_RECEIPT.json` with `diff_sha256`, `quiz_sha256`, and `receipt_sha256`.
- Returns exit code `0`.

## Running the clean fix

```bash
prgate --diff examples/drive-by-auth-pr/focused_fix.patch \
  --issue-text examples/drive-by-auth-pr/issue.txt \
  --fail-on slop
```

Expected outcome:
- Verdict: `PASSED`, forensics flags `0`, exit code `0`.

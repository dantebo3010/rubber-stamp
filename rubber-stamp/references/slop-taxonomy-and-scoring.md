# Slop Taxonomy and Scoring Reference

This reference documents every hunk category, slop forensics rule, risk weight, and score computed by `prgate`.

## 1. Hunk Categories

| Category | Meaning | Included in behavioral churn? |
|---|---|---|
| `BEHAVIORAL_CORE` | Non-test, non-doc, non-config code edits that change runtime logic (excluding blank and comment lines inside the hunk). | Yes |
| `TEST_DELTA` | Edits inside test files (`test_*`, `*_test.py`, `*.test.*`, `*.spec.*`, `tests/`, `__tests__/`, `conftest.py`). | No (tracked separately for coverage gating) |
| `CONFIG_OR_DEPS` | Manifests, lockfiles, YAML/TOML/JSON config, CI workflows, Dockerfiles, Makefiles. | No |
| `DOCS_COMMENTS` | Markdown/RST/TXT docs, licenses, or comment-only hunks inside code files. | No |
| `COSMETIC_NOISE` | Blank-line churn, whitespace shifts, or single/double-quote-only swaps where normalized lines match. | No |

## 2. Signal Ratio and Cognitive Load Score

- `signal_ratio = behavioral_churn / max(raw_churn, 1)` (equals `1.0` for empty diffs).
- `cognitive_load_score` (0 to 100) sums four capped components:
  - Behavioral volume: `min(35, behavioral_churn * 1.4)`
  - Noise drag: `min(20, collapsed_noise_lines * 0.25)`
  - Core file spread: `min(15, core_files * 5)`
  - Risk density: `min(30, high_risk_hunks * 12)` (or `max_hunk_risk * 0.12` when zero hunks reach 60 risk)

## 3. Six Forensics Rules

| Rule ID | Severity | Default Threshold | Trigger |
|---|---|---|---|
| `SLOP-001` | `SLOP` | `max_unrelated_churn_ratio = 0.40` | Non-test, non-doc code edits with zero identifier/issue overlap exceed 40% of total code churn. |
| `SLOP-002` | `SLOP` | Exact match | Newly added Python or JS/TS function whose sole statement delegates directly via `return other_fn(...)`. |
| `SLOP-003` | `SLOP` | `narrator_overlap_threshold = 0.60` | Added comment mirrors at least 60% of the adjacent code line's semantic tokens (comments containing `because`, `workaround`, `invariant`, `RFC`, `CVE`, `TODO`, `FIXME`, or `NOTE:` are skipped). |
| `SLOP-004` | `HIGH_RISK` | Always on | Removed guards (`if not`, `raise`, `assert`, `401`, `403`, expiry/signature checks), bare `except:` / `except Exception: pass`, permissive flags (`allow_origins=["*"]`, `chmod 777`, `verify=False`, `verify_signature=False`, `verify_exp=False`, `shell=True`, `eval(`), or skipped/deleted test assertions. |
| `SLOP-005` | `UNTESTED_CORE` | `untested_risk_threshold = 35` | `BEHAVIORAL_CORE` hunks scoring >= 35 risk with zero matching `TEST_DELTA`. |
| `SLOP-006` | `SLOP` | `min_drift_lines = 4` | When `--issue-text` is supplied, code files changing >= 4 lines with zero issue-keyword or anchor-symbol overlap. |

## 4. Per-Hunk Risk Scoring (0 to 100)

`BEHAVIORAL_CORE` hunks start at `25 + min(18, behavioral_lines * 2)` and add:
- `+18` for security-sensitive file paths (`auth`, `security`, `crypto`, `perm`, `token`, `login`, `session`, `middleware`, `guard`).
- `+18` for auth/secret tokens (`token`, `jwt`, `session`, `password`, `secret`).
- `+20` for expiry/signature terms (`exp`, `expiry`, `verify_exp`, `verify_signature`).
- `+18` for access-control terms (`401`, `403`, `permission`, `role`, `admin`).
- `+24` for permissive security flags (`allow_origins`, `chmod 777`, `verify=False`, `shell=True`, `debug=True`).
- `+16` / `+22` for broad or silently swallowed exceptions.
- `+20` when a deleted line removes a conditional guard, `raise`, `assert`, `401`, or `403`.
- `+18` for injection-sensitive sinks (`sql`, `execute`, `subprocess`, `eval`, `exec`, `pickle`).

## 5. Comprehension Gate Hashing

For each question `Q{idx}`, `prgate` generates a 16-byte random hex `salt` and computes:

```
answer_sha256 = SHA256("{salt}:{qid}:{OPTION_LETTER}")
```

Plaintext answers are never stored in the quiz JSON. `COMPREHENSION_RECEIPT.json` records `diff_sha256`, `quiz_sha256`, `receipt_sha256`, score, threshold, UTC timestamp, and per-question digest match results.

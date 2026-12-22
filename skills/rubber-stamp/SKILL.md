---
name: rubber-stamp
description: Slice noisy PR diffs down to behavioral hunks, detect AI slop smells and weakened guards (unrelated churn, hollow pass-through wrappers, narrator comments, removed auth/expiry checks, swallowed exceptions, test-free risk hunks, issue-to-diff drift), generate a 3-question SHA-256 salted comprehension quiz, render an offline dark-mode HTML dossier, and emit COMPREHENSION_RECEIPT.json before merge. Trigger on "rubber-stamp", "/prgate", "prgate", "review this PR diff", "slice this diff", or "stop rubber-stamping".
---

# Rubber Stamp (`prgate`)

Stop clicking "LGTM" on diffs nobody actually read.

Rubber Stamp runs deterministic, zero-network, Python standard-library forensics on any unified `git diff` file or live revision range. It collapses cosmetic and comment churn, highlights the lines that actually alter runtime behavior, flags 6 slop and security smell classes, and locks merges behind a 3-question comprehension receipt tied to SHA-256 salted answer digests.

## When to use this skill

- Reviewing an AI-generated or oversized pull request diff before merging.
- Checking whether a diff sneaks in weakened auth guards, bare `except: pass`, `allow_origins=["*"]`, `verify=False`, `chmod 777`, or skipped test assertions.
- Measuring how much of a PR matches its linked issue (`--issue-text`).
- Generating a grounded 3-question comprehension quiz and HTML dossier for human sign-off.
- Enforcing a deterministic CI merge gate with `--fail-on {slop,untested_core,high_risk}`.

## Workflow

1. **Slice the diff**
   Run `scripts/prgate.py` against a patch file (`--diff FILE` or `-` for stdin) or a git range (`--range main..HEAD`):
   ```bash
   python rubber-stamp/scripts/prgate.py --diff path/to/changes.patch --issue-text path/to/issue.txt --fail-on high_risk
   ```
   Every hunk is classified into `BEHAVIORAL_CORE`, `TEST_DELTA`, `CONFIG_OR_DEPS`, `DOCS_COMMENTS`, or `COSMETIC_NOISE`.

2. **Inspect the 6 slop & risk forensics rules**
   - `SLOP-001` **Unrelated Churn Ratio**: code churn in files with zero identifier or issue overlap (`> 40%` default).
   - `SLOP-002` **Hollow Pass-Through Wrappers**: newly added single-return delegating functions.
   - `SLOP-003` **Narrator Comments**: added comments restating the adjacent code line literally.
   - `SLOP-004` **Weakened-Guard Mutations**: removed `if not` / `raise` / `assert` / `401` / `403` / expiry checks, bare `except:` / `except Exception: pass`, permissive flags (`allow_origins=["*"]`, `verify=False`, `chmod 777`, `shell=True`), and skipped or deleted test assertions.
   - `SLOP-005` **Test-Free Risk Hunks**: high-risk `BEHAVIORAL_CORE` edits with zero matching `TEST_DELTA`.
   - `SLOP-006` **Issue-to-Diff Drift**: code edits unrelated to `--issue-text` keywords.

   Read [references/slop-taxonomy-and-scoring.md](references/slop-taxonomy-and-scoring.md) for rule thresholds, risk weights, and cognitive-load formula.

3. **Generate quiz & offline HTML dossier**
   ```bash
   python rubber-stamp/scripts/prgate.py --diff path/to/changes.patch \
     --issue-text path/to/issue.txt \
     --generate-quiz quiz.json \
     --html dossier.html
   ```
   Quiz JSON stores **only SHA-256 salted answer-key digests**, never plaintext letters. Open `dossier.html` in any browser offline to inspect risk heatbars and answer the 3 grounded questions.

4. **Verify answers & emit receipt**
   ```bash
   python rubber-stamp/scripts/prgate.py --diff path/to/changes.patch \
     --generate-quiz quiz.json \
     --verify-answers answers.json \
     --output COMPREHENSION_RECEIPT.json
   ```
   Returns exit code `0` (`PASSED`) when all required answers match their SHA-256 digest, or exit code `2` (`BLOCKED`) otherwise.

## CLI Options Reference

| Flag | Purpose |
|---|---|
| `--diff FILE` | Unified diff/patch path (or `-` for stdin). |
| `--range BASE..HEAD` | Live `git diff` across a revision range (safe argv, no `shell=True`). |
| `--issue-text TEXT_OR_FILE` | Inline scope text or file path for drift checks. |
| `--generate-quiz FILE` | Write 3-question SHA-256 salted quiz JSON. |
| `--verify-answers FILE` | Grade submitted answers JSON and emit `COMPREHENSION_RECEIPT.json`. |
| `--config FILE` | JSON config overriding thresholds (see `assets/prgate.config.example.json`). |
| `--output FILE` | Write formatted report or receipt JSON to `FILE`. |
| `--html FILE` | Render offline dark-mode HTML PR Triage & Quiz Gate Dossier. |
| `--format {text,json,markdown}` | Output format (default: `text`). |
| `--fail-on {slop,untested_core,high_risk}` | Exit `1` if findings meet or exceed threshold. |
| `--dry-run` | Preview analysis without writing any files. |
| `--verbose` | Print parsing and threshold diagnostics to `stderr`. |
| `--version` | Show `Rubber Stamp (prgate) 0.1.0`. |
| `--help` | Show CLI usage and options. |

## Bundled resources

- `scripts/prgate.py` and `scripts/engine/` — pure Python stdlib engine (zero network calls, zero `eval`).
- `assets/prgate.config.example.json` — customizable rule thresholds and quiz settings.
- `assets/pr_checklist_template.md` — copy-paste PR description checklist template.
- `references/slop-taxonomy-and-scoring.md` — scoring formula and all 6 detector definitions.
- `references/worked-example.md` — side-by-side walkthrough of `sloppy_agent.patch` vs `focused_fix.patch`.

## Response guidance for agents

When summarizing `prgate` output for the user:
1. Lead with the raw-to-behavioral churn reduction (for example `118 raw -> 17 behavioral core lines`) and the cognitive load score.
2. Call out every `HIGH_RISK` finding first with exact `file:line` and concrete remediation.
3. Collapse noise categories into one summary line instead of pasting cosmetic diffs.
4. Present the 3 comprehension questions verbatim **without** revealing answer letters, and ask the reviewer to submit answers to `--verify-answers`.
5. Keep tone crisp, dryly witty, and directly actionable.

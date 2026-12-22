<div align="center">

<img src="assets/logo.png" alt="Rubber Stamp logo" width="220" />

# Rubber Stamp

*No more merging 1,200 lines nobody read.*

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Version: 0.1.0](https://img.shields.io/badge/Release-v0.1.0-blue.svg)](https://github.com/himanshu5trpth/rubber-stamp/releases/tag/v0.1.0)
[![Platforms](https://img.shields.io/badge/Platforms-ChatGPT%20%7C%20Codex%20%7C%20Claude%20%7C%20Antigravity-6f42c1.svg)](#install)
[![CI](https://img.shields.io/github/actions/workflow/status/himanshu5trpth/rubber-stamp/ci.yml?branch=main&label=CI)](.github/workflows/ci.yml)

</div>

Rubber Stamp (`prgate`) slices noisy pull request diffs down to the lines that change runtime behavior, flags six classes of agent slop and weakened guards, and locks merges behind a three-question comprehension quiz verified with SHA-256 salted digests. It runs offline using Python 3.10+ standard library modules with zero network calls and zero `eval()`.

## Why it matters and who benefits

AI coding agents can turn a five-line fix into a 400-line pull request packed with narrator comments, formatting swaps, pass-through wrappers, and drive-by helper edits. Reviewers get tired, scroll to the bottom, and click "Approve." One deleted expiry check or swallowed `except Exception: pass` rides straight into production.

- **Developers and maintainers** see behavioral risk hunks first and hide cosmetic or comment noise behind one collapsed summary.
- **Security reviewers** catch removed `if not` / `raise` / `401` / `403` checks, wildcard CORS (`allow_origins=["*"]`), `verify=False`, `chmod 777`, and skipped tests before merge.
- **Researchers and students** use the offline HTML dossier and three-question trace gate to verify they understood every risky edit before submitting code.
- **Teams running CI** enforce deterministic exit codes with `--fail-on slop`, `--fail-on untested_core`, or `--fail-on high_risk`.

## How it works

![Rubber Stamp Quick Overview](assets/overview.png)

Feed `prgate` a unified patch file, stdin (`-`), or a live `git diff` range (`--range main..HEAD`). It classifies every hunk into `BEHAVIORAL_CORE`, `TEST_DELTA`, `CONFIG_OR_DEPS`, `DOCS_COMMENTS`, or `COSMETIC_NOISE`, scores cognitive load from 0 to 100, checks six slop rules, and builds a grounded three-question quiz with redacted plaintext answers.

## See it run

![Rubber Stamp walkthrough](assets/demo.gif)

Read the full verbatim CLI transcript in [assets/demo-transcript.txt](assets/demo-transcript.txt). The walkthrough runs `prgate` against the bundled `examples/drive-by-auth-pr/` patches: `sloppy_agent.patch` exits `1` with 17 flags across all six rules, renders the dark-mode HTML dossier, stamps a `PASSED (3/3)` SHA-256 receipt, and then `focused_fix.patch` clears `--fail-on slop` with zero flags and exit code `0`.

## Install

Choose your host or install the CLI directly.

| Host | Invocation | Install target |
|---|---|---|
| **Claude** | `/prgate` or `/rubber-stamp` | Plugin marketplace or `~/.claude/skills/` |
| **Antigravity** | `/prgate` or `/rubber-stamp` | `.agents/plugins/marketplace.json` or `~/.gemini/antigravity/skills/` |
| **ChatGPT / Codex** | Prompt mention or `prgate` CLI | Repo root `plugin.json` or local `pip install -e .` |
| **Terminal / CI** | `prgate --help` | Python `>= 3.10`, zero dependencies |

### Claude

```bash
claude plugin marketplace add https://github.com/himanshu5trpth/rubber-stamp
claude plugin install rubber-stamp@rubber-stamp-marketplace
```

### Antigravity

Clone the repository and add it as a plugin or copy the skill folder:

```bash
git clone https://github.com/himanshu5trpth/rubber-stamp.git
cp -r rubber-stamp/skills/prgate ~/.gemini/antigravity/skills/prgate
cp -r rubber-stamp/skills/rubber-stamp ~/.gemini/antigravity/skills/rubber-stamp
```

You can also point Antigravity's plugin loader at the bundled `.agents/plugins/marketplace.json` and root `plugin.json`.

### ChatGPT / Codex

Clone the repository and expose `plugin.json` or run `prgate` directly from the workspace:

```bash
git clone https://github.com/himanshu5trpth/rubber-stamp.git
cd rubber-stamp
python -m pip install --no-build-isolation --no-deps -e .
prgate --version
```

### Direct ZIP download

1. Download the archive from [GitHub Releases](https://github.com/himanshu5trpth/rubber-stamp/releases) or **Code -> Download ZIP**.
2. Extract it and run `./prgate --help` (Linux/macOS), `prgate.cmd --help` (Windows), or `python rubber-stamp/scripts/prgate.py --help`.

## Quick start

```bash
# 1. Block a noisy patch containing weakened auth guards and unrelated churn
prgate --diff examples/drive-by-auth-pr/sloppy_agent.patch \
  --issue-text examples/drive-by-auth-pr/issue.txt \
  --generate-quiz quiz.json \
  --html dossier.html \
  --fail-on high_risk

# 2. Verify reviewer answers into a SHA-256 receipt
prgate --diff examples/drive-by-auth-pr/sloppy_agent.patch \
  --generate-quiz quiz.json \
  --verify-answers examples/drive-by-auth-pr/answers_passing.json \
  --output COMPREHENSION_RECEIPT.json

# 3. Confirm the scoped fix passes cleanly
prgate --diff examples/drive-by-auth-pr/focused_fix.patch \
  --issue-text examples/drive-by-auth-pr/issue.txt \
  --fail-on slop

# 4. Scan commits in a live repository
prgate --range main..HEAD --format markdown --output pr-report.md --fail-on untested_core
```

## CLI options

| Option | Description |
|---|---|
| `--diff FILE` | Unified git diff/patch path, or `-` to read from stdin. |
| `--range BASE..HEAD` | Runs `git diff --no-color --unified=3` safely without `shell=True`. |
| `--issue-text TEXT_OR_FILE` | Inline issue text or file path used for scope-drift checks. |
| `--generate-quiz FILE` | Writes a 3-question quiz JSON storing only SHA-256 salted digests. |
| `--verify-answers FILE` | Grades submitted answers JSON and writes `COMPREHENSION_RECEIPT.json`. |
| `--config FILE` | Overrides default thresholds from a JSON file. |
| `--output FILE` | Writes the formatted report (or receipt JSON with `--verify-answers`). |
| `--html FILE` | Renders an offline dark-mode HTML PR Triage & Quiz Gate Dossier. |
| `--format {text,json,markdown}` | Output format for stdout and `--output` (default: `text`). |
| `--fail-on {slop,untested_core,high_risk}` | Exits `1` when any finding meets or exceeds the threshold. |
| `--dry-run` | Prints the preview without writing any output files. |
| `--verbose` | Logs config, file counts, and extracted issue keywords to `stderr`. |
| `--version` | Prints `Rubber Stamp (prgate) 0.1.0`. |
| `--help` | Displays usage and flag descriptions. |

## Detailed workflow

![Rubber Stamp Full Component Architecture](assets/architecture.png)

### Stage 1: Parse and slice hunks (`engine/diff_slicer.py`)

The parser reads `diff --git` headers, renames, new/deleted files, binary markers, and plain `---` / `+++` unified diffs. It tags each hunk with one of five categories (`BEHAVIORAL_CORE`, `TEST_DELTA`, `CONFIG_OR_DEPS`, `DOCS_COMMENTS`, `COSMETIC_NOISE`), excludes comment-only and blank lines from behavioral churn counts, and scores each hunk from 0 to 100 based on security tokens, removed guards, broad exception handlers, and change size.

### Stage 2: Scan six slop and risk rules (`engine/slop_smell_detector.py`)

| Rule ID | Severity | What it catches |
|---|---|---|
| `SLOP-001` | `SLOP` | Unrelated churn in code files with zero identifier or issue overlap (default limit: `40%`). |
| `SLOP-002` | `SLOP` | Newly added Python or JS/TS pass-through functions containing one delegating `return`. |
| `SLOP-003` | `SLOP` | Added narrator comments that repeat the next line while skipping `because`, `workaround`, `invariant`, `RFC`, `CVE`, `TODO`, `FIXME`, and `NOTE:`. |
| `SLOP-004` | `HIGH_RISK` | Removed guards (`if not`, `raise`, `assert`, `401`, `403`, expiry/signature checks), bare `except:` or `except Exception: pass`, permissive flags (`allow_origins=["*"]`, `verify=False`, `chmod 777`, `shell=True`, `eval(`), and skipped or deleted test assertions. |
| `SLOP-005` | `UNTESTED_CORE` | Behavioral core hunks scoring `>= 35` risk with no matching test delta. |
| `SLOP-006` | `SLOP` | Code edits changing `>= 4` lines with zero overlap against `--issue-text` keywords. |

### Stage 3: Quiz gate and SHA-256 receipt (`engine/comprehension_quizzer.py`)

`prgate` builds three grounded multiple-choice questions targeting the highest-risk mutations across distinct risk classes (`removed_guard`, `swallowed_except`, `permissive_flag`, falling back to `branch_delta` or `statement_delta`). Each question stores a 16-byte random hex salt and `SHA256("{salt}:{qid}:{OPTION}")` so plaintext answer letters stay out of the quiz file. Running `--verify-answers` checks each choice against its digest and emits `COMPREHENSION_RECEIPT.json` with `diff_sha256`, `quiz_sha256`, and `receipt_sha256`. A passing score exits `0`; a blocked score exits `2`.

### Stage 4: Offline HTML dossier (`engine/html_dossier.py`)

Passing `--html dossier.html` generates a single dark-mode HTML file with zero external CDN requests and HTML-escaped diff lines to prevent XSS. It displays KPI cards, a stacked noise-vs-signal bar, a collapsed `<details>` table for non-core churn, expanded behavioral hunks with risk heatbars, and interactive multiple-choice cards with offline pure-JS SHA-256 checking and `answers.json` export.

## Worked example numbers

Running `prgate` on the bundled `examples/drive-by-auth-pr/` fixtures yields:

| Patch | Raw churn | Behavioral core | Cognitive load | Flags | Exit (`--fail-on`) |
|---|---|---|---|---|---|
| `sloppy_agent.patch` | 61 (`+52/-9`) | 38 (`62%`) | `68/100` | 17 (`SLOP-001`..`SLOP-006`) | `1` (`high_risk`) |
| `focused_fix.patch` | 13 (`+12/-1`) | 3 (`23%`, 10 test lines) | `24/100` | 0 | `0` (`slop`) |

## Bundled files

- `rubber-stamp/SKILL.md` (mirrored under `skills/rubber-stamp/` and `skills/prgate/`): agent skill instructions.
- `rubber-stamp/scripts/prgate.py` and `engine/`: pure stdlib CLI and analysis modules.
- `rubber-stamp/assets/prgate.config.example.json`: editable threshold configuration template.
- `rubber-stamp/assets/pr_checklist_template.md`: copy-paste pull request review checklist.
- `rubber-stamp/references/slop-taxonomy-and-scoring.md`: full rule thresholds and scoring weights.
- `rubber-stamp/references/worked-example.md`: step-by-step walkthrough of both example patches.
- `examples/drive-by-auth-pr/`: `issue.txt`, `sloppy_agent.patch`, `focused_fix.patch`, and `answers_passing.json`.
- `tests/test_prgate.py`: `unittest` suite covering diff parsing, all six rules, quiz hashing, receipts, live git ranges, XSS escaping, and every CLI option.

## Testing

```bash
python -m unittest discover -s tests -v
```

## License

MIT License. Copyright (c) 2026 Himanshu Tripathi. See [LICENSE](LICENSE).


## GitHub Actions PR comment

`scripts/post_pr_comment.py` posts a markdown report as one sticky PR comment (updated in place on later runs, matched by a hidden marker). It uses only the standard library, and a missing or read-only token - the usual case for fork PRs - warns instead of failing CI.

```yaml
name: prgate
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Build report
        run: python rubber-stamp/scripts/prgate.py --range "origin/${{ github.base_ref }}..HEAD" --format markdown --output report.md
      - name: Post sticky comment
        if: always()
        env:
          GH_TOKEN: ${{ github.token }}
        run: python scripts/post_pr_comment.py --report report.md
```

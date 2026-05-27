# secure-review-action

A security-focused AI code review GitHub Action that combines static analysis, repository context, and LLM reasoning to produce structured pull request findings.

`secure-review-action` is designed for developers and small teams that want security-oriented PR review comments. It is intentionally not a generic style reviewer and it is not a replacement for human security review.

## What It Does

- Runs deterministic built-in checks for common secret and risky-code patterns.
- Uses Semgrep when the CLI is available on the runner.
- Runs `npm audit --json` when a `package-lock.json` exists in the scanned target.
- Builds bounded, sanitized repository context for Anthropic review.
- Writes structured JSON findings and SARIF output.
- Publishes a PR summary comment and high-confidence inline comments when running on `pull_request`.
- Maps PR patches before publishing inline comments, so review comments are only attempted on added right-side lines.

## Security Boundaries

The action avoids sending full repositories, generated files, vendored dependencies, lockfiles, or build artifacts to the LLM by default. Context sent to Anthropic is capped by `max-input-chars` and long literals plus common token formats are redacted before prompting.

The action requires `ANTHROPIC_API_KEY` only when AI review is enabled. Dry runs and deterministic checks work without it.

## Usage

```yaml
name: Security review

on:
  pull_request:

permissions:
  contents: read
  pull-requests: write
  issues: write
  security-events: write

jobs:
  secure-review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: your-org/secure-review-action@v1
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
          max-input-chars: "60000"
          max-findings: "25"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: secure-review-results.sarif
```

Use `issues: write` for the summary comment and `pull-requests: write` for review comments. Use `security-events: write` only if you upload SARIF to code scanning.

## Inputs

| Input | Default | Purpose |
| --- | --- | --- |
| `anthropic-api-key` | empty | Anthropic API key. Prefer `${{ secrets.ANTHROPIC_API_KEY }}`. |
| `github-token` | `${{ github.token }}` | Token for PR metadata and comments. |
| `model` | `claude-3-5-haiku-20241022` | Anthropic model. |
| `max-input-chars` | `60000` | Hard cap for sanitized LLM context. |
| `max-findings` | `25` | Maximum normalized findings to publish/write. |
| `fail-on-high` | `false` | Fail the job when high or critical findings exist. |
| `dry-run` | `false` | Skip Anthropic and GitHub publishing; write artifacts only. |
| `target-path` | `.` | Local/demo scan path when no PR diff is available. |
| `output-json` | `secure-review-findings.json` | JSON findings path. |
| `output-sarif` | `secure-review-results.sarif` | SARIF path. |

## Outputs

| Output | Purpose |
| --- | --- |
| `findings-count` | Number of normalized findings. |
| `high-count` | Number of high or critical findings. |
| `json-path` | JSON artifact path. |
| `sarif-path` | SARIF artifact path. |

## Local Demo

The repository includes a seeded vulnerable demo app in `demo/vulnerable-app`.

```bash
INPUT_DRY_RUN=true INPUT_TARGET_PATH=demo/vulnerable-app node dist/index.js
node --test
```

Expected behavior: the dry run writes `secure-review-findings.json` and `secure-review-results.sarif`, and the findings include deterministic detections for dynamic code execution, command injection risk, SQL concatenation risk, and a demo token pattern.

## Current Milestone

Milestone 1 is an end-to-end action skeleton with local deterministic security checks, optional Semgrep/npm audit integration, bounded Anthropic review, PR publishing, JSON output, SARIF output, and a seeded demo target.

Milestone 2 adds a real TypeScript source/build path and PR patch-line mapping for safer inline review comments. Next milestones should add richer language-specific rules, fixture-based GitHub API integration tests, and a live GitHub PR smoke test.

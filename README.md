# secure-review-action

A security-focused code review GitHub Action that combines deterministic checks, optional Semgrep, dependency audit, PR comments, structured JSON, and SARIF output.

`secure-review-action` is designed for developers and small teams that want security-oriented pull request review comments. It is intentionally not a generic style reviewer, and it is not a replacement for human security review.

## What It Does

- Runs deterministic built-in checks for common secret and risky-code patterns.
- Uses Semgrep when the CLI is available on the runner.
- Runs `npm audit --json` when a `package-lock.json` exists in the scanned target.
- Writes structured JSON findings and SARIF output.
- Publishes a PR summary comment and high-confidence inline comments when running on `pull_request`.
- Maps PR patches before publishing inline comments, so review comments are only attempted on added right-side lines.

## Security Boundaries

The action does not send repository content to any third-party analysis API. It avoids generated files, vendored dependencies, lockfiles, and build artifacts by default. The current review path is deterministic/static-analysis focused: built-in rules, optional Semgrep, optional npm audit, normalized findings, and GitHub/SARIF publishing.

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
      - uses: SuvenSeo/secure-review-action@v0.1.0
        with:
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
| `github-token` | `${{ github.token }}` | Token for PR metadata and comments. |
| `max-findings` | `25` | Maximum normalized findings to publish/write. |
| `fail-on-high` | `false` | Fail the job when high or critical findings exist. |
| `dry-run` | `false` | Skip GitHub publishing; write artifacts only. |
| `target-path` | `.` | Local/demo scan path when no pull request diff is available. |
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
npm test
```

Expected behavior: the dry run writes `secure-review-findings.json` and `secure-review-results.sarif`, and the findings include deterministic detections for dynamic code execution, command injection risk, SQL concatenation risk, and a demo token pattern.

## Website

This repository also contains a static Vercel site in `public/`. The site is only the project landing/docs page; the GitHub Action itself runs in GitHub Actions.

## Current Milestone

The current milestone is an end-to-end deterministic security review action with TypeScript source, compiled `dist/`, local rules, optional Semgrep/npm audit integration, PR patch-line mapping, guarded GitHub publishing, JSON output, SARIF output, a seeded vulnerable demo target, and a static Vercel project page.

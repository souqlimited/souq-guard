## Souq Guard

[![Release](https://img.shields.io/github/v/release/souqlimited/souq-guard)](https://github.com/souqlimited/souq-guard/releases)
[![Go Reference](https://img.shields.io/badge/Go%20Reference-pkg.go.dev-00ADD8?logo=go&logoColor=white)](https://pkg.go.dev/github.com/souqlimited/souq-guard)
[![License](https://img.shields.io/github/license/souqlimited/souq-guard)](./LICENSE)
[![Public Good](https://img.shields.io/badge/Public%20Good-yes-brightgreen)](https://github.com/souqlimited/souq-guard)

**Deterministic pull request security gate for secrets, Nigerian PII, infrastructure as code and GitHub workflows.**

Souq Guard runs on every pull request, scans only the lines added by the change, posts inline review comments and check annotations, uploads SARIF to GitHub code scanning, and blocks on high-confidence findings. It works offline and on private runners, masks secrets and personal data in every output, and maps findings to CBN, NDPA, ISO 27001, NIST CSF and PCI DSS control language. Workflow Hardener, Data Guard and Fix are baked into the same gate.

### Why

| Question | Answer |
|---|---|
| Why does Souq Guard exist? | Small Nigerian fintech, bank and SME teams need a fast, deterministic gate on pull requests without standing up a full static analysis platform. Souq Guard builds on the Souq Posture rule packs, Nigerian PII patterns, redaction engine and control mappings, then adds pull request diff scanning, inline comments, check annotations, SARIF upload and an audit trail. Workflow Hardener, Data Guard and Fix are built in rather than shipped as separate tools. |
| Who will use it? | Founders and small engineering teams in fintechs and SMEs; bank security and change-management teams that need evidence for every change; platform engineers who want a pull request gate that runs offline or on self-hosted runners. |

### What it checks

| Group | Examples |
|---|---|
| Secrets | AWS access keys, private keys, database URLs, GitHub and Slack tokens, Google API keys, Stripe live keys, Azure storage keys, JWTs, bearer tokens, generic API keys and passwords |
| Nigerian PII | BVN, NIN, TIN, bank account numbers and Nigerian phone numbers, with keyword context and placeholder filtering |
| Nigerian data guard | PII written to logs, error messages or API responses without masking; BVN/NIN collection forms without consent markers or privacy notice references; stored BVN/NIN fields without retention controls |
| Infrastructure as code | Terraform public storage, public databases, encryption disabled and open ingress; Kubernetes privileged pods and host namespaces; Docker Compose privileged containers, host networking and Docker socket mounts; CloudFormation public access |
| GitHub workflows | `pull_request_target`, pull request head checkout, expression injection, unpinned third-party Actions, `write-all` permissions, long-lived cloud keys, `secrets: inherit`, OIDC token misuse and cloud authentication jobs without environment approvals |

Findings map to CBN CSF, NDPA 2023 and GAID 2025, NIST CSF 2.0, ISO/IEC 27001:2022 and PCI DSS 4.0. A mapping is context, not an audit, certification or legal opinion.

### Baked-in modules

| Module | What it adds to the gate |
|---|---|
| **Souq Workflow Hardener** | The workflow rule pack and a file-level workflow analyzer: `pull_request_target`, head checkout, expression injection, unpinned Actions, `write-all`, long-lived cloud keys, `secrets: inherit`, OIDC granted in a `pull_request_target` workflow or at workflow scope, and cloud authentication jobs without environment approvals |
| **Souq Data Guard** | Masking checks for logs, error messages and API responses; consent and privacy notice checks on BVN/NIN collection forms; retention checks on stored BVN/NIN fields, alongside the core Nigerian PII patterns |
| **Souq Fix** | `mode: fix` keeps the blocking gate and adds deterministic fixes where a safe one-line replacement exists: private storage ACLs, database visibility, encryption, privileged and host-namespace containers, and `write-all` workflow permissions. It posts inline suggestions, writes `fixes.patch`, can apply fixes to a local working tree with `scan --apply-fixes`, and can push a bot commit to the pull request branch with `commit-fixes: true` (same-repo PRs only, `contents: write`). Secrets never get a suggested patch or automatic rotation |

Analyzers report only on lines added by the pull request, so an existing workflow is never blamed for an untouched line.

### Quick start

Requires Go 1.26 or newer, and `git` on `PATH`.

```bash
go build -o souqguard ./cmd/souqguard
./souqguard init
./souqguard scan --repo .
```

With no `--base`, `scan` checks uncommitted and untracked changes against `HEAD`. To compare a branch with its base:

```bash
./souqguard scan --repo . --base main --mode block
```

### GitHub Action

Add a workflow with full history so the base commit is available:

```yaml
name: Souq Guard

on:
  pull_request:

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: souqlimited/souq-guard@v1
        with:
          mode: warn        # start with warn, move to block when ready
```

The Action posts inline review comments, emits check annotations, writes a step summary, uploads `report.sarif` to GitHub code scanning and appends every bot action to `souqguard-report/audit.jsonl`. It defaults to `warn` on first rollout; set `mode: block` to fail checks on blocking findings.

| Input | Description | Default |
|---|---|---|
| `mode` | `warn`, `block` or `fix` | config file, then `warn` |
| `block-on` | Minimum severity that can block | config file, then `high` |
| `min-confidence` | Minimum confidence that can block | config file, then `high` |
| `base` | Base git ref | pull request base commit |
| `head` | Head git ref | `HEAD` |
| `config` | Config file path | `.souqguard.yaml` |
| `output` | Output directory | `souqguard-report` |
| `formats` | Report formats | `json,md,sarif` |
| `exclude` | Extra comma-separated path globs | empty |
| `comment` | Post inline review comments | `true` |
| `annotations` | Emit check annotations | `true` |
| `upload-sarif` | Upload SARIF to code scanning | `true` |
| `create-issues` | Open an issue for exposed secrets | `false` |
| `summary` | Write the step summary | `true` |
| `dry-run` | Print planned actions without calling the API | `false` |
| `commit-fixes` | Push a bot commit with safe fixes (mode `fix`, same-repo PRs, needs `contents: write`) | `false` |
| `token` | GitHub token | `github.token` |

Fork pull requests receive a read-only token, so comments, SARIF upload and autofix commits are skipped with a warning; the scan, annotations and exit code still work. Add `security-events: write` and `pull-requests: write` only for trusted branches, and add `contents: write` only when you enable `commit-fixes`.

### Modes and gate rules

| Mode | Behaviour |
|---|---|
| `warn` | Reports findings as warnings and exits `0`. Use for the first rollout |
| `block` | Fails the check (exit `1`) when a finding meets both thresholds |
| `fix` | Same gate as `block`. In PR mode, posts deterministic inline suggestions, writes `fixes.patch`, and with `commit-fixes: true` pushes a bot commit to the pull request branch for same-repo PRs. `scan --apply-fixes` updates files in the local working tree |

A finding blocks only when its severity is at or above `block_on` and its confidence is at or above `min_confidence`. The defaults are `high` and `high`, so strong signals such as AWS keys, private keys, Stripe live keys, BVN, NIN, public storage and `pull_request_target` block, while medium-confidence signals such as generic API keys, unpinned Actions and expression injection become comments and warnings. Lower `min_confidence` to `medium` to block more.

Secrets are never auto-rotated and never receive a suggested patch. When a secret is found, the comment explains the fix and the summary or issue shows the CBN 24-hour and NDPC 72-hour reporting checklist.

### Configuration

`souqguard init` writes `.souqguard.yaml`:

```yaml
mode: warn
block_on: high
min_confidence: high
comment: true
annotations: true
upload_sarif: true
create_issues: false
exclude:
  - "generated/**"
# disable_rules: ["NG-PII-PHONE"]
# severity_overrides:
#   NG-PII-PHONE: low
output: souqguard-report
formats: ["json", "md", "sarif"]
```

Command-line flags override the config file.

### Commands and flags

| Command | Purpose |
|---|---|
| `souqguard init [--force]` | Write `.souqguard.yaml` |
| `souqguard scan` | Scan an uncommitted change or a `base...head` diff |
| `souqguard pr` | Pull request gate: comments, annotations, SARIF upload and issues |
| `souqguard rules` | List the embedded rule catalog |
| `souqguard version` | Print the version |

Shared `scan` and `pr` flags:

| Flag | Description |
|---|---|
| `--repo` | Local repository path (default `.`) |
| `--base` | Base git ref. `pr` defaults to the pull request base commit |
| `--head` | Head git ref (default `HEAD`) |
| `--config` | Config file (default `.souqguard.yaml`) |
| `--mode` | `warn`, `block` or `fix` |
| `--block-on` | `critical`, `high`, `medium` or `low` |
| `--min-confidence` | `high`, `medium` or `low` |
| `--out` | Output directory (default `souqguard-report`) |
| `--format` | `json,md,sarif` |
| `--exclude` | Extra path glob to exclude (repeatable) |
| `--disable-rule` | Rule ID to disable (repeatable) |
| `--quiet` | Suppress progress output |

`scan` also accepts `--annotations`, `--summary` and `--apply-fixes`. `pr` accepts `--pr`, `--repo-slug`, `--token`, `--api-url`, `--event`, `--dry-run`, `--commit-fixes`, `--create-issues`, `--no-create-issues`, `--no-comment`, `--no-annotations`, `--no-upload-sarif` and `--no-summary`.

Exit codes: `0` pass, `1` blocking findings in `block` or `fix` mode, `2` usage or runtime error.

### Outputs

| File | Contents |
|---|---|
| `findings.json` | Machine-readable report with metadata, summary and findings |
| `summary.md` | Markdown report with findings, redacted evidence and control mappings |
| `report.sarif` | SARIF 2.1.0 for GitHub code scanning |
| `fixes.patch` | Unified diff of safe fixes when `mode` is `fix` and fixable findings exist |
| `audit.jsonl` | Append-only audit log of scans, comments, issues, suggestions, patches, applied fixes, autofix commits and SARIF uploads |

### Rule packs and mappings

- `rules/secrets.yaml` — secrets with high-confidence patterns and placeholder filtering.
- `rules/nigerian-pii.yaml` — BVN, NIN, TIN, account numbers and phone numbers with keyword context.
- `rules/iac.yaml` — Terraform, Kubernetes, Docker Compose and CloudFormation checks, with deterministic fixes where safe.
- `rules/workflows.yaml` — GitHub Actions pipeline hardening, including the file-level OIDC and environment approval checks from Workflow Hardener.
- `rules/data-guard.yaml` — Data Guard masking, consent, privacy notice and retention checks.
- `rules/controls.yaml` — CBN CSF, NDPA/GAID, NIST CSF 2.0, ISO 27001:2022 and PCI DSS 4.0 mappings.

Rules and mappings are embedded in the binary, so the tool works without a network or rule directory. Add a rule in a YAML pack and a test under `internal/scan`.

### How the gate works

1. Reads the diff with `git diff --unified=0` and keeps only added lines and their line numbers.
2. Skips binary files, lockfiles, dependency directories and configured exclusions.
3. Runs deterministic line rules, multiline rules and context rules on the added lines only. Unchanged lines are never reported.
4. For changed workflow files, runs the file-level Workflow Hardener analyzer and keeps only findings anchored to added lines.
5. Masks secrets and personal data at the match, then runs a second redaction pass over every snippet, annotation, comment, issue, report and log line.
6. Decides whether the finding blocks from severity and confidence, then writes reports and the audit log.
7. In `pr` mode, posts one inline comment per file and line (deduplicated by fingerprint), a summary review once per head commit, optional issues for exposed secrets, and uploads SARIF through the GitHub REST API.

It sends no telemetry and uploads no code. In `pr` mode it calls only the GitHub API endpoints needed for comments, issues and SARIF upload.

### Safety and privacy

- Deterministic rules only: no AI, no speculative blocking, no auto-rotation.
- Only lines added by the pull request are scanned.
- Secret and personal data values are masked in stdout, annotations, review comments, issues, JSON, Markdown and SARIF, even when the gate fails.
- Runs offline; results stay on the runner unless the operator chooses to post them.
- PR mode needs a token to post comments and upload SARIF. Use `--dry-run` to inspect planned actions first.
- Never paste a real secret into a Souq Guard issue or pull request comment.

### Docker

```bash
docker build -t souqguard .
docker run --rm -v "$PWD:/work" souqguard scan --repo /work --base main --out /work/souqguard-report
```

### Development

```bash
gofmt -w .
go vet ./...
go test ./...
go build -o souqguard ./cmd/souqguard
```

### Licence

This project is licensed under the [MIT License](./LICENSE).

### Security

See [SECURITY.md](SECURITY.md) for reporting a vulnerability in Souq Guard itself.

### Copyright

(c) 2026 [Souq Limited](https://souqlimited.org/). All Rights Reserved.

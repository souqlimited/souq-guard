# Contributing to Souq Guard

Thank you for improving Souq Guard. Keep contributions small, deterministic and safe.

## Before you start

- Read the README and SECURITY.md.
- For a new rule, open an issue describing the risk, the evidence it should capture, why it belongs on a pull request gate and whether it should block or comment.
- Do not submit offensive payloads, credential attacks or rules that contact external systems.

## Development

Requirements: Go 1.26 or newer, and `git`.

```bash
gofmt -w .
go vet ./...
go test ./...
go build -o souqguard ./cmd/souqguard
```

## Adding a rule

1. Add the rule to the relevant YAML pack under `rules/` or change a built-in control mapping in `rules/controls.yaml`.
2. Set severity and confidence honestly. Only high-confidence findings should block under the defaults.
3. Describe what happens, why it matters and how to fix it in plain English.
4. Redact evidence before it reaches a finding. Never place raw secrets, BVN, NIN or full account numbers in evidence, tests, comments or issues.
5. Keep the default mode deterministic. Uncertain signals belong in comments, not blocks.
6. Add a test under `internal/scan` that proves the finding fires and the raw value does not appear in any output.

## Pull requests

- One topic per pull request.
- Include a short description of the change and test results.
- Keep report formats and CLI flags backward compatible where possible.
- Do not add telemetry, remote code loading or upload of source data by default.
- Do not claim CBN approval, certification or audit equivalence in output.

## Commit style

Use short imperative messages, for example:

```
add workflow pull_request_target rule
fix redaction of account numbers in review comments
```

## Licence

By contributing, you agree that your contribution is licensed under the MIT licence in LICENSE.

# Changelog

All notable changes to Souq Guard are recorded here.

## [1.0.0] - 2026-12-19

### Added

- `souqguard scan` for diff-only scans of uncommitted changes or a `base...head` range.
- `souqguard pr` pull request gate: inline review comments, summary review, check annotations, step summary, SARIF upload to GitHub code scanning, optional rotation issues and a JSONL audit log.
- `souqguard init`, `souqguard rules` and `souqguard version` commands.
- Deterministic rule packs: secrets, Nigerian PII (BVN, NIN, TIN, account number, phone), Terraform, Kubernetes, Docker Compose, CloudFormation and GitHub Actions workflow hardening.
- Gate modes `warn`, `block` and `fix`, with blocking controlled by severity and confidence thresholds. Defaults to `warn`.
- Deterministic inline suggestions in `fix` mode for safe IaC fixes. Secrets never receive a suggested patch or automatic rotation.
- Redaction of secrets and personal data in snippets, annotations, comments, issues, reports and logs.
- SARIF 2.1.0 output with rule properties, security severity, control mappings and partial fingerprints.
- Control mappings for CBN CSF, NDPA 2023 and GAID 2025, NIST CSF 2.0, ISO/IEC 27001:2022 and PCI DSS 4.0.
- CBN 24-hour and NDPC 72-hour incident reporting checklist for exposed secrets and high-risk personal data.
- Composite GitHub Action, Dockerfile, CI and release workflows, tests and demo files.

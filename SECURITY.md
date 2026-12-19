# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a vulnerability in Souq Guard

Email **tech@souqlimited.org** with:

- a short description of the issue and its impact;
- steps to reproduce or a proof of concept;
- the version, operating system and command used;
- any suggested fix or mitigation.

Please do not open a public issue for an unfixed vulnerability. We aim to acknowledge reports within three working days and will agree a disclosure timeline with you. Do not include real customer data, real BVN, NIN or live credentials in a report; use synthetic test data.

## Safe harbour

We will not pursue legal action against researchers who make a good-faith effort to follow this policy, avoid privacy violations, avoid service disruption and only test the Souq Guard tool or systems they own or are authorised to test.

## Scope

This policy covers the Souq Guard source code, release binaries, official container image and GitHub Action. It does not cover third-party repositories, pull requests or systems analysed by users of the tool. Only run Souq Guard on repositories you own or have permission to assess.

## What the tool does not do

Souq Guard is a deterministic static gate. It does not rotate secrets, modify source files, exploit targets or act as a penetration test, audit, certification or legal opinion. Findings come from pattern and configuration rules and can produce false positives or false negatives.

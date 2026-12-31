# Project Governance

This document defines the governance model, maintainer roles, and decision-making process for **Sovereign Zero-Trust & Auto Kill-Switch Gateway**.

## Roles
- **Lead Maintainer:** `@ahmed69boukhrouf-crypto` — responsible for architecture direction, security release sign-off, and vulnerability triage.
- **Contributors:** Anyone submitting issues, Pull Requests, security disclosures, or documentation improvements under the MIT License and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
- **Co-Maintainer Path (Bus Factor Growth):** Active contributors with sustained high-quality security or engineering PRs may be invited to join as Co-Maintainers with commit and review privileges on `main`.

## Decision Making & Releases
- Technical changes are proposed via GitHub Issues or Pull Requests and must pass all automated CI gates (`node-tests-and-redteam`, `go-dataplane-tests`, `10-Vector Live Adversarial Gauntlet`, `CodeQL v4`, and `OpenSSF Scorecard`).
- Releases follow **Semantic Versioning (`MAJOR.MINOR.PATCH`)**, are documented in [`CHANGELOG.md`](CHANGELOG.md), and publish verified `SHA256SUMS` and a `CycloneDX 1.5 SBOM`.
- Critical security fixes follow the 24h acknowledgment / 72h remediation SLA defined in [`SECURITY.md`](SECURITY.md).

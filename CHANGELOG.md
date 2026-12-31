# Changelog

All notable changes to **Sovereign Zero-Trust & Auto Kill-Switch Gateway** are documented in this file.

## [2.0.0] - 2027-01-01
### Added
- **Go Endpoint Device Posture Attestation Agent (`go-dataplane/zt-agent/`):** Cross-platform Go CLI probing real OS disk encryption (`BitLocker`/`FileVault`/`LUKS`) and host firewall, minting short-lived `Ed25519`-signed `X-Device-Attestation` tokens verified cryptographically by `HumanFactorDefenseEngine` (`requireSignedAttestation`).
- **Unified Sealed HSM + CA Zero-Downtime Key Rotation (`src/crypto/ca.js`, `src/auth/oidc.js`, `src/gateway/server.js`):** All session tokens carry the active HSM `kid` and rotate seamlessly via `POST /api/hsm/rotate` with zero active-session downtime and encrypted on-disk HSM persistence.
- **Real PostgreSQL v3 Binary Wire-Protocol Parser (`src/proxy/tcp-proxy.js`):** Parses fragmented binary `'Q'` (Simple Query) and `'P'` (Extended Parse) wire frames mid-stream to block destructive SQL statements before reaching the backend.
- **Production Cloud Verification:** Added `GET /health` readiness probe, hardened `/dashboard` OWASP ZAP security headers, fixed Helm `ztTls` boolean coercion, and verified 4/4 cloud jobs (`Real Kubernetes kind 2/2 Pod`, `Docker + Trivy + OWASP ZAP`, `Real PostgreSQL 16 + Redis 7 HA`, and `Go -race + 45s Fuzzing`).
- **Quality & Security Badges:** Earned **Linux Foundation OpenSSF Best Practices (100% Passing — #19099)** and **SonarQube Cloud Quality Gate: PASSED** (`0` bugs, `0` code smells, `8/8` test suites PASS).

## [1.5.1] - 2026-12-31
### Security & Supply-Chain Hardening
- **5-Wave Global Security & Cryptographic Audit (`reports/GLOBAL_5WAVE_AUDIT_REPORT.md`):**
  - Constant-time admin API key & CSRF comparison (`SHA-256` + `crypto.timingSafeEqual`), AEAD domain-separated AAD (`sovereign-ca-v1`, `sovereign-hsm-v1`), `Buffer` zeroization, and `0o600` private key permissions.
  - OIDC `RS256 -> HS256` downgrade block, token replay protection, SAML 2.0 `groups`-scoped extraction & XSW/replay defense, and strict ASN.1 BER LDAP BindResponse validation.
  - Unauthenticated LDAP SSRF rejection (`403 LDAP_HOST_NOT_ALLOWED`), server-enforced `webauthnOrigin`, DLP compression-bypass prevention (`accept-encoding: identity`), and bounded in-memory maps.
  - WAF anti-bypass fixes (unclosed `/*`, `UNION/**/SELECT`, allowlist traversal), K8s Guard path normalization & RBAC/secrets blocking, split-TCP SQL/SSH/MongoDB rolling buffer, and Go Data Plane IPv6 + `%ZZ` + constant-time SSH hardening.
  - Non-root `Dockerfile` (`USER 1000:1000`), hardened `docker-compose.ha.yml`, and Kubernetes Helm Chart alignment (`ztTls` upstream scheme, probes, `capabilities.drop: ["ALL"]`).
  - Added regression test suite (`test/security-hardening.test.js`, 7/7 suites PASS).
- **OpenSSF Scorecard Supply-Chain Hygiene:**
  - Pinned all GitHub Actions across `ci.yml`, `gauntlet.yml`, `codeql.yml`, and `scorecard.yml` to immutable 40-character commit SHAs with `persist-credentials: false` and least-privilege top-level `permissions: { contents: read }`.
  - Added explicit `files` whitelist, `license`, `repository`, and `keywords` in `package.json` and synchronized `v1.5.1` across `package.json`, Helm `Chart.yaml`, and `ztctl`.

## [1.5.0] - 2026-12-31
### Added
- **Human-Factor & Insider-Threat Defense Engine (`src/security/human-defense.js`):**
  - Four-Eyes Dual-Control approval & No Self-Approval enforcement for critical `JIT` requests (`src/policy/engine.js`).
  - Inline DLP & PII Masking (redacts credit cards, API secrets, and private keys in proxied responses + anti-bulk export cap).
  - Canary Honeytoken Traps (`/.env`, `/backup.sql`, `/admin-passwords.txt`, `/id_rsa`) triggering instant 100-risk `Auto Kill-Switch`.
  - Device Posture verification (`diskEncrypted=true;osPatched=true`) and Impossible Travel detection.
  - Zero-friction actionable `ztctl jit` hints on `JIT_GRANT_REQUIRED`.
- **Real-World Hardening:**
  - WAF `monitor` (dry-run) mode and `wafAllowlistPaths` (`src/security/waf.js`).
  - Deep Anti-Bypass Normalization in Node.js and Go (`deepNormalize` defeating double/triple URL encoding and SQL comment obfuscation).
  - Real PostgreSQL 8-byte `SSLRequest` handshake (`--pg-ssl`) in `src/proxy/tcp-proxy.js` and `bin/ztctl.js`.
- **OpenSSF Best Practices Governance:** Added `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and `CHANGELOG.md`.

## [1.4.1] - 2026-12-31
### Changed
- Standardized entire repository, Admin Dashboard, and RFP specification (`docs/RFP_TECHNICAL_SPECIFICATION.md`) to 100% formal English.
- Added printable 8-slide Executive Pitch Deck (`docs/deck.html`) on GitHub Pages.
- Aligned `Dockerfile` to `golang:1.26-alpine` + `npm ci --omit=dev` + `bin/ztctl.js`, and wired automatic `ZT_ADMIN_PORT` listener in `src/index.js` and `src/cluster.js`.

## [1.4.0] - 2026-12-30
### Added
- `ztctl` Operator & Developer CLI (`bin/ztctl.js`).
- MongoDB / NoSQL Guard (`dropDatabase`, `dropCollection`, `deleteMany({})`, `$where`).
- Isolated Management Plane Port (`isolateAdminPlane` / `ZT_ADMIN_PORT`).
- 10-Vector Live Adversarial Gauntlet (`scripts/adversarial-gauntlet.js` + `.github/workflows/gauntlet.yml`).
- Sustained Soak & Memory-Leak Stability Test (`scripts/soak-test.js`).
- 24/7 Real-Time Critical Alert Webhook Notifier (`src/security/notifier.js`).

## [1.3.0] - 2026-12-30
### Added
- TLS-Terminated SQL Guard, Kubernetes API Guard (`src/security/k8s-guard.js`), Threat Intelligence & CISA KEV Feed (`src/security/threat-intel.js`), Go Data Plane L7 Adaptive Auto-Ban, Kubernetes Helm Chart, L3/L4 Anti-DDoS hardening guide, and Apache Guacamole RDP video recording sidecar.

## [1.2.0] - 2026-12-30
### Added
- NIST SP 800-207 & OWASP ASVS L2/L3 Compliance Suite, CycloneDX 1.5 SBOM generator, 142,231 Go Native Fuzzing executions, GitHub CodeQL v4, OpenSSF Scorecard, and Dependabot.

## [1.0.0] - 2026-12-30
### Added
- Initial release: Sovereign Control Plane (Node.js), Go High-Speed Data Plane & Real SSH-2.0 Bastion, Persistent SQLite + PostgreSQL (`pg`) Multi-Node HA, Redis RESP Kill-Switch Bus, WebAuthn/FIDO2, OIDC (`RS256/JWKS`), SAML 2.0, Direct LDAP v3, Sealed SoftHSM, SHA-256 Tamper-Evident Audit Chain, and Air-Gapped Offline Bundle.

# Sovereign Zero-Trust & Auto Kill-Switch Gateway

[![CI & NIST/OWASP Compliance](https://github.com/ahmed69boukhrouf-crypto/sovereign-zero-trust-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/ahmed69boukhrouf-crypto/sovereign-zero-trust-gateway/actions/workflows/ci.yml)
[![10-Vector Live Adversarial Gauntlet](https://github.com/ahmed69boukhrouf-crypto/sovereign-zero-trust-gateway/actions/workflows/gauntlet.yml/badge.svg)](https://github.com/ahmed69boukhrouf-crypto/sovereign-zero-trust-gateway/actions/workflows/gauntlet.yml)
[![CodeQL Security Analysis](https://github.com/ahmed69boukhrouf-crypto/sovereign-zero-trust-gateway/actions/workflows/codeql.yml/badge.svg)](https://github.com/ahmed69boukhrouf-crypto/sovereign-zero-trust-gateway/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/ahmed69boukhrouf-crypto/sovereign-zero-trust-gateway/badge)](https://scorecard.dev/viewer/?uri=github.com/ahmed69boukhrouf-crypto/sovereign-zero-trust-gateway)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/19099/badge)](https://www.bestpractices.dev/projects/19099)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=ahmed69boukhrouf-crypto_sovereign-zero-trust-gateway&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=ahmed69boukhrouf-crypto_sovereign-zero-trust-gateway)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

An **Air-Gapped, 100% On-Premise Sovereign Zero-Trust Control Plane & High-Speed Go Data Plane** engineered to protect critical government, banking, and legacy infrastructure against modern cyberattacks (unpatched legacy systems, lateral movement, supply-chain/vendor breaches, phishing/session hijacking, and delayed detection).

---

## Core Architecture

`User / Vendor -> [Go High-Speed Data Plane + Real SSH-2.0 Bastion] -> [Sovereign Control Plane: FIDO2/OIDC/SAML/LDAP + JIT Policy + OWASP WAF + UEBA + Auto Kill-Switch] -> Hidden Legacy / Internal Services`

### Key Capabilities
- **100% Sovereign & Air-Gapped:** Runs completely on-premise with offline packaging (`MANIFEST.sha256` integrity verification) and zero cloud lock-in.
- **High-Speed Go Data Plane + Real SSH-2.0 Bastion:** Compiled Go reverse proxy (`go-dataplane/`) with sub-millisecond WAF, adaptive L7 auto IP-ban, and a real `golang.org/x/crypto/ssh` bastion blocking destructive commands (`rm -rf /`, `cat /etc/shadow`, `curl | bash`).
- **Isolated Management Plane & `ztctl` CLI:** Optional dedicated internal admin port (`ZT_ADMIN_PORT`) separating `/dashboard` and `/api/*` from the public proxy, plus a fast operator CLI (`bin/ztctl.js`) for `login`, `jit`, `status`, `tunnel`, and `kill`.
- **Phishing-Resistant Identity & Enterprise Federation:** Ed25519 challenge-response, WebAuthn/FIDO2 verification, device+IP session binding, **OIDC (`RS256/JWKS` & `HS256`)**, **SAML 2.0**, and **Direct LDAP v3 (`Active Directory`)**.
- **Default-Deny Micro-segmentation & Just-In-Time (`JIT`) Access:** Ephemeral role-scoped access approvals, strict Vendor Isolation, and Egress Allowlist filtering.
- **Virtual Patching WAF, Threat Intel & Protocol Guards:** OWASP CRS virtual patching (`SQLi`, `XSS`, `XXE`, `Path Traversal`, `SSRF`, `Log4Shell JNDI`, `Prototype Pollution`, `CMDi`), **CISA KEV Threat Intelligence**, **TLS-Terminated SQL Guard**, **MongoDB/NoSQL Guard**, **Kubernetes API Guard**, UEBA behavioral anomaly detection, and instant **Auto Kill-Switch** (`< 3ms`) with 24/7 Webhook alerts.
- **Sealed HSM Vault & Tamper-Evident Audit Chain:** Non-exportable `SoftHSM` with zero-downtime key rotation, `AES-256-GCM` encrypted CA key persistence, SHA-256 hash-chained audit logs, and `JSON` / `RFC 5424 Syslog` SIEM export.
- **Multi-Node Active-Active HA:** Built-in `SQLite` (single-node) + official `PostgreSQL` (`pg`) driver + `Redis RESP` Kill-Switch pub/sub bus + `Docker Compose HA` stack (`Nginx + 2 Gateways + Go Data Plane + Postgres 16 + Redis 7 + Keycloak`).
- **Enterprise Admin Dashboard:** Hardened `HttpOnly; SameSite=Strict` cookie + CSRF auth, KPI cards, Dynamic Service & Identity CRUD, and interactive **SSH/SQL Session Replay Player**.

---

## Live Verification & Global Compliance Readiness

See the full measured audit report in [`reports/CERTIFICATION_READINESS_REPORT.md`](reports/CERTIFICATION_READINESS_REPORT.md) and [`reports/sbom.cyclonedx.json`](reports/sbom.cyclonedx.json).

- **10-Vector Live Adversarial Gauntlet (`npm run test:gauntlet`):** `10/10 PASS` (sub-3ms Auto Kill-Switch containment)
- **NIST SP 800-207 (Zero Trust) + OWASP ASVS L2/L3 + Chaos Resilience:** `10/10 (100%)`
- **Automated Red-Team Security Audit:** `7/7 PASS`
- **Go Native Fuzzing (`FuzzInspectWAF`, `FuzzVerifyEd25519Token`, `FuzzIsDangerousSshCommand`):** `142,231` adversarial executions — `0` crashes, `0` bypasses
- **Sustained Soak & Memory-Leak Test (`npm run perf:soak`):** `1,500/1,500 OK` — bounded memory, 100% audit chain integrity
- **SCA (`npm audit`) & `go vet`:** `0` vulnerabilities

---

## Quick Start

```bash
# 1. Initialize sovereign SQLite DB, TLS X.509 certificate, and .env.sovereign
npm run setup

# 2. Run all tests & security audits
npm test
npm run security:redteam
npm run audit:compliance
npm run sbom:generate

# 3. Start Control Plane + Admin Dashboard (http://127.0.0.1:8443/dashboard)
npm start

# 4. Build Air-Gapped Offline Bundle (dist/sovereign-zt-offline-bundle)
npm run package:offline
```

---

## Sovereign Regulatory Alignment (`CNDP Law 09-08` • `DGSSI` • `NIS2` • `GDPR`)

| Framework | Requirement | How Sovereign Zero-Trust Gateway (`v1.5.0`) Delivers |
|---|---|---|
| **Morocco `CNDP (Law 09-08)`** | Data sovereignty & strict personal data residency | `100% On-Premise / Air-Gapped` — zero keys, sessions, or traffic routed through foreign clouds |
| **Morocco `DGSSI`** | Privileged access control, network isolation & auditability | Isolated Management Plane (`ZT_ADMIN_PORT`), `JIT` access, `SSH-2.0` / `TLS SQL` / `MongoDB` / `K8s` guards, `SHA-256` audit chain |
| **EU `NIS2` & `GDPR`** | Supply-chain risk control, encryption & rapid incident containment | Strict Vendor Isolation, `CISA KEV` Threat Intel, `AES-256-GCM` + `SoftHSM`, `< 3ms` `Auto Kill-Switch` & `SIEM Syslog` export |

---

## Editions, Enterprise Support & Channel Partners

| Edition | Target | Included |
|---|---|---|
| **Community (`MIT` — Free)** | Labs, SMEs, Developers | Full Open-Source Control Plane, Go Data Plane, SSH-2.0 Bastion, TLS SQL Guard, K8s Guard, Inline DLP & Canary Traps, Air-Gapped Offline Bundle |
| **Done-For-You Deployment (`48h–72h`)** | Startups, SMEs, DevOps Teams | Turnkey on-premise setup (`Docker` / `Linux` / `K8s`), `SSH/PostgreSQL` Bastion, `WAF` hardening, `OIDC/SAML/LDAP` SSO integration & handover runbook |
| **Enterprise Sovereign (`Annual License`)** | Banks, Government, Mid/Large Enterprises | Multi-Node HA Deployment (`PostgreSQL`/`Redis`/`K8s Helm`), Custom `AD/SAML/HSM` Integration, `SLA` Support, & Dedicated Onboarding |
| **Channel Partner / Reseller** | Cybersecurity & IT Integrators | White-label / co-branded deployment for client portfolios (`25%–30%` partner margin) + RFP Technical Support |

**Book a 48-Hour On-Premise Deployment, Free 14-Day Pilot, or Enterprise License:**  
`ahmed69boukhrouf@gmail.com` • Live Simulator: https://ahmed69boukhrouf-crypto.github.io/sovereign-zero-trust-gateway/ • Pitch Deck: https://ahmed69boukhrouf-crypto.github.io/sovereign-zero-trust-gateway/deck.html

<sub>*Open-source software is provided under the MIT License (`AS IS`, without warranty). Paid engagements cover engineering deployment, integration, and configuration consulting services.*</sub>


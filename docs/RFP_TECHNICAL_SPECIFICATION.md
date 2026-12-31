# Official RFP Technical Specification Sheet (`v1.5.0`)

**Product:** Sovereign Zero-Trust & Auto Kill-Switch Gateway (`v1.5.0`)  
**License:** MIT Open-Source (Community Edition) / Annual SLA License (Enterprise Sovereign Edition)  
**Repository & Public Audits:** https://github.com/ahmed69boukhrouf-crypto/sovereign-zero-trust-gateway  
**Interactive Simulator:** https://ahmed69boukhrouf-crypto.github.io/sovereign-zero-trust-gateway/  
**Executive Pitch Deck:** https://ahmed69boukhrouf-crypto.github.io/sovereign-zero-trust-gateway/deck.html

---

## 1. Architecture & Deployment Modes
- **100% Sovereign & Air-Gapped (`On-Premise`):** Zero sensitive data, cryptographic keys, or session tokens ever leave the organization's infrastructure or route through third-party foreign clouds.
- **Supported Deployment Targets:** Signed Air-Gapped Offline Bundle (`MANIFEST.sha256`), Linux `systemd`, `Docker Compose HA` (`Nginx` + 2 Gateway nodes + `Go Data Plane` + `PostgreSQL 16` + `Redis 7` + `Keycloak`), and `Kubernetes Helm Chart`.
- **Isolated Management Plane (`ZT_ADMIN_PORT`):** Completely separates the Admin Dashboard and Control Plane APIs (`/dashboard`, `/api/*`) onto a dedicated internal management listener, rejecting all administrative requests on the public proxy port (`HTTP 403 MANAGEMENT_PLANE_ISOLATED`).

## 2. Identity, Authentication & Enterprise Federation
- **Phishing-Resistant Authentication:** Cryptographic `Ed25519` challenge-response, `FIDO2 / WebAuthn` assertion verification, and strict session binding to client IP and device fingerprint (`Device & Session Binding`).
- **Enterprise Identity Federation:** `OIDC` (`RS256/JWKS` & `HS256`), `SAML 2.0` (`RSA-SHA256` signed XML assertions), and direct `LDAP v3` (`Active Directory`).
- **Operator & Developer CLI (`ztctl`):** Terminal-native workflow for `login`, `jit`, `status`, `tunnel`, and emergency `kill` commands.

## 3. Access Control, Application & Protocol Security
- **Default-Deny Policy & Just-In-Time (`JIT`) Access:** Role-based micro-segmentation, time-bounded ephemeral access grants, strict third-party `Vendor Isolation`, and `Egress Allowlist` filtering.
- **High-Speed Go Data Plane (`sovereign-dataplane`):** Compiled Go reverse proxy with sub-millisecond WAF inspection and adaptive Layer 7 `Auto IP-Ban`.
- **Virtual Patching WAF & Threat Intelligence:** `OWASP CRS` virtual patching (`SQLi`, `XSS`, `XXE`, `SSRF`, `Path Traversal`, `Log4Shell JNDI`, `Prototype Pollution`, `CMDi`) + online/offline `Threat Intelligence & CISA KEV` signature engine.
- **Protocol-Aware Bastions & Session Recording:**
  - **Real SSH-2.0 Bastion (`golang.org/x/crypto/ssh`):** Decrypts SSH sessions and blocks destructive commands (`rm -rf /`, `cat /etc/shadow`, `curl | bash`, reverse shells) mid-stream.
  - **TLS-Terminated SQL Guard (`PostgreSQL / MySQL`):** Terminates TLS inside the tunnel to inspect and block destructive queries (`DROP TABLE`, `TRUNCATE`, `COPY TO PROGRAM`, `ALTER ROLE`).
  - **MongoDB / NoSQL Guard:** Blocks `dropDatabase`, `dropCollection`, `deleteMany({})`, `$where`, and `db.eval`.
  - **Kubernetes API Guard:** Blocks unauthorized `DELETE /namespaces`, `pods/exec`, cluster-wide `secrets` reads, and `clusterrolebindings` privilege escalation.
  - **Windows RDP Video Recording:** Supported via isolated `Apache Guacamole` sidecar (`deploy/docker-compose.rdp-guacamole.yml`).

## 4. Autonomous Containment, Cryptography & Compliance
- **UEBA & Auto Kill-Switch (`< 3ms`):** Behavioral anomaly detection triggers instant session revocation, identity freeze, active tunnel termination, multi-node `Redis RESP` Kill-Switch broadcast, and 24/7 real-time `Webhook` alerts (`Slack / Telegram / Discord`).
- **Cryptographic Security:** `AES-256-GCM + scrypt` encrypted CA key persistence and sealed non-exportable `SoftHSM` vault with zero-downtime key rotation.
- **Auditability & SIEM Integration:** `SHA-256` hash-chained tamper-evident audit log, `RFC 5424 Syslog` and `JSON` SIEM export, built-in **SSH/SQL Session Replay Player**, and `CycloneDX 1.5 SBOM`.
- **Regulatory Alignment & Public Verification:**
  - **Compliance Alignment:** `NIST SP 800-207` (`100%`), `OWASP ASVS L2/L3` (`100%`), `CNDP (Law 09-08)` local data residency, `DGSSI` security guidelines, `EU NIS2`, and `GDPR`.
  - **Continuous Public Verification (`GitHub Actions`):** `10-Vector Live Adversarial Gauntlet (10/10 PASS)`, `142,231` `Go Native Fuzzing` executions (`0` crashes), `1,500/1,500` Sustained Soak Test, `GitHub CodeQL v4 (PASS)`, and `OpenSSF Scorecard (PASS)`.

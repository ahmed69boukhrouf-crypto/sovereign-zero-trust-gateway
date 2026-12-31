# Sovereign Zero-Trust Gateway — 5-Wave Global Security & Cryptographic Audit Report (`v1.5.0`)

**Date:** 2026-12-31  
**Execution Model:** 5 Waves (4 Parallel Wave-1 Audit Agents -> Wave-2 Crypto/Auth & Control Plane Hardening -> Wave-3 Go Data Plane, Proxy, Storage & Infra Hardening -> Wave-4 Regression Suite -> Wave-5 Full Verification Gauntlet)  
**Skills Applied:** `crypto-spec-audit`, `crypto-mode-review`, `crypto-constant-time-verify`

---

## Executive Verification Summary

| Suite / Verification | Result |
| :--- | :--- |
| **Node.js Automated Test Suites (`npm run test:coverage`)** | **7/7 PASS** (`87.90%` line coverage, `82.86%` functions) |
| **Red-Team Security Audit (`npm run security:redteam`)** | **7/7 PASS** |
| **10-Vector Live Adversarial Gauntlet (`npm run test:gauntlet`)** | **10/10 PASS (100%)** in `1447.4ms` |
| **NIST SP 800-207 / OWASP ASVS / Chaos Audit (`npm run audit:compliance`)** | **10/10 (100%)** |
| **Go Data Plane Static & Unit Checks (`go vet` + `go test -v`)** | **PASS (0 warnings, 0 failures)** |
| **Go Data Plane Binary Rebuild (`sovereign-dataplane.exe`)** | **Built cleanly (`-ldflags="-s -w"`)** |

---

## Summary of Vulnerabilities Identified & Fixed Across Waves 1–4

### 1. Cryptography & Identity Federation (`src/crypto/*`, `src/auth/*`)
- **OIDC Algorithm Downgrade & Replay (`src/auth/oidc.js`):** Automatically disabled `HS256` when `RS256` JWKS keys are registered (`OIDC_HS256_DISABLED_WITH_JWKS`), added bounded SHA-256 token replay protection (`OIDC_TOKEN_REPLAY`), enforced `claims.sub` / `nbf` / RFC 7519 `aud` array validation, fixed stale role retention on re-login, and removed unused challenge memory leak.
- **SAML 2.0 Attribute Injection & Replay (`src/auth/saml-ldap.js`):** Restricted `<AttributeValue>` group extraction strictly to `<Attribute Name="groups">`, added `NotBefore` validation, enforced single-assertion anti-XSW & SHA-256 replay protection, and fixed stale role retention.
- **LDAP ASN.1 BER Response Validation (`src/auth/saml-ldap.js`):** Replaced naive `resp.includes(...)` with strict ASN.1 BER TLV parsing (`SEQUENCE -> MessageID -> BindResponse 0x61 -> ENUMERATED 0x0a 0x01 0x00`).
- **CA / HSM / TLS Hardening (`src/crypto/ca.js`, `hsm.js`, `tls.js`):**
  - Eliminated unzeroizable JS string copy of decrypted CA private keys (pass `Buffer` directly to `crypto.createPrivateKey` before `fill(0)`).
  - Enforced strict 2-part token validation + numeric `exp`, added `exp` to internal assertions, and bounded `ca.challenges` at 10,000 entries.
  - Converted HSM `passphrase` to private `#passphrase` and restricted `verify(..., keyId)` strictly to the requested key ID.
  - Enforced `0o600` file permissions on `server.key` and fixed X.690 DER integer encoding in `derInt()`.

### 2. Control Plane, WAF, Policy & Human-Defense (`src/gateway/server.js`, `src/policy/*`, `src/security/*`)
- **Unauthenticated LDAP SSRF & WebAuthn Origin Enforcement (`src/gateway/server.js`):** Blocked attacker-supplied non-loopback `ldapHost` (`403 LDAP_HOST_NOT_ALLOWED`) and enforced server-configured `config.webauthnOrigin`.
- **Crash & Injection Resistance (`src/gateway/server.js`):** Wrapped request handler in top-level `try/catch`, hardened `parseCookies` with `Object.create(null)` + `try/catch`, replaced bare `JSON.parse` with `safeJsonParse`, validated service URLs, and blocked prototype-pollution keys (`__proto__`/`constructor`/`prototype`).
- **DLP & Proxy Hardening (`src/gateway/server.js`):** Forced `accept-encoding: identity` when DLP is active (blocking gzip DLP bypass), enforced `maxResponseBytes` across all response types with immediate `proxyRes.destroy()`, enabled `https.request` for HTTPS upstreams, stripped upstream `authorization`, bounded `adminSessions`, and wired `tcpProxy` + `haBus` into `executeAutoKillSwitch`.
- **WAF Anti-Bypass (`src/security/waf.js`):** Fixed unclosed `/*` truncation bypass and `UNION/**/SELECT` collapse bypass, hardened `allowlistPaths` with URL decoding + `path.posix.normalize` + segment boundary check, removed broken `\b` around `'--` and bounded SQLi regex against ReDoS, and bounded rate-limiter buckets.
- **Kubernetes API Guard (`src/security/k8s-guard.js`):** Added multi-round URL decoding + path normalization and expanded blocking to namespace-scoped secrets, pod `attach`/`portforward`, and RBAC role/binding mutations.
- **Human-Defense & Policy (`src/security/human-defense.js`, `src/policy/engine.js`):** Replaced backtracking credit-card regex, prevented impossible-travel overwrite of last known good location, URL-decoded Canary Trap paths (`/%2eenv`), enforced Longest-Prefix Match in `matchService`, clamped JIT `durationMsOverride`, revoked `pending_second_approval` grants, and hardened `evaluateEgress` against IP/localhost suffix bypasses.

### 3. Go Data Plane & SSH-2.0 Bastion (`go-dataplane/*`)
- **WAF & IPv6 Fixes (`go-dataplane/main.go`):** Fixed IPv6 client key parsing with `net.SplitHostPort`, replaced `url.QueryUnescape` with tolerant 3-pass percent-decoding (blocks `%ZZ` bypass), inspected both spaced and collapsed comment forms, normalized `User-Agent`, fixed `WAF-SQLI-01` regex, bounded `rateLimiter` maps, added full `http.Server` / `http.Transport` timeouts + `MaxBytesReader`, and removed internal `upstream` URL from `/dataplane/health`.
- **SSH-2.0 Bastion Hardening (`go-dataplane/ssh_bastion.go`):** Moved credentials to `ZT_SSH_USER`/`ZT_SSH_PASS` with SHA-256 + `crypto/subtle.ConstantTimeCompare`, added 10s handshake deadline + `defer ch.Close()`, parsed `exec` via `ssh.Unmarshal`, bounded shell scanner to 64KB, and expanded dangerous SSH command patterns.

### 4. Proxy, Storage, CLI & Container Infrastructure
- **TCP/TLS Proxy (`src/proxy/tcp-proxy.js`):** Added 512-byte rolling buffer across TCP chunks (blocks split-packet SQL/SSH/MongoDB bypasses), expanded SQL Guard (`TRUNCATE`, `COPY ... FROM PROGRAM`), added 5s handshake timeout + byte accumulation on PostgreSQL `SSLRequest`, and guarded `cleanup()` against duplicate execution.
- **Storage & HA (`src/storage/db.js`, `pg-store.js`, `ha-adapter.js`):** Added SQLite `PRAGMA busy_timeout = 5000`, changed `audit_logs` to append-only `INSERT`, attached `pool.on('error')` and fixed missing `ON CONFLICT DO UPDATE` columns in `pg-store.js`, replaced regex Redis parser with incremental RESP2 line framing + optional `AUTH` + auto-reconnect in `ha-adapter.js`.
- **CLI & Deployment (`bin/ztctl.js`, `Dockerfile`, `docker-compose.ha.yml`, `deploy/helm/`):** Set `0o600` permissions on CLI session file + fetch timeouts + port validation; hardened `Dockerfile` with `CGO_ENABLED=0`, `USER 1000:1000`, and `HEALTHCHECK`; fixed `PG_PASS` interpolation + healthchecks + `cap_drop: [ALL]` in `docker-compose.ha.yml`; aligned Helm `ZT_UPSTREAM` scheme with `ztTls`, added `runAsUser: 1000`, `automountServiceAccountToken: false`, `capabilities.drop: ["ALL"]`, probes, and release-scoped selectors.

---

## New Regression Test Coverage
- Added `test/security-hardening.test.js` covering WAF anti-bypass, K8s Guard normalization & RBAC/secrets, encoded Canary Traps & Impossible Travel integrity, Policy Longest-Prefix & Egress hardening, LDAP SSRF rejection, OIDC RS256->HS256 downgrade & replay rejection, SAML replay rejection, and split-TCP SQL Guard interception.

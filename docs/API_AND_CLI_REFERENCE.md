# REST API & `ztctl` CLI Reference Manual (`v1.5.0`)

This manual documents all public and administrative external interfaces exposed by **Sovereign Zero-Trust & Auto Kill-Switch Gateway**.

---

## 1. Authentication & Federation Endpoints (Public Plane)

| Method & Path | Purpose | Required Headers / Body |
|---|---|---|
| `POST /auth/challenge` | Request single-use Ed25519 auth nonce | JSON: `{ "identityId": "op-01" }` |
| `POST /auth/verify` | Verify Ed25519 signature & mint device-bound token | Header `X-Device-Fingerprint`; JSON: `{ "identityId", "nonce", "signatureBase64" }` |
| `POST /auth/webauthn/options` | Issue WebAuthn / FIDO2 challenge options | JSON: `{ "identityId": "admin-01" }` |
| `POST /auth/webauthn/verify` | Verify WebAuthn assertion (`clientDataJSON` + `authenticatorData` + signature) | Header `X-Device-Fingerprint`; JSON assertion payload |
| `POST /auth/oidc/exchange` | Exchange OIDC ID Token (`RS256/JWKS` or `HS256`) for Zero-Trust session | Header `X-Device-Fingerprint`; JSON: `{ "idToken": "<jwt>" }` |
| `POST /auth/saml/acs` | SAML 2.0 Assertion Consumer Service (`RSA-SHA256` XML) | Header `X-Device-Fingerprint`; JSON: `{ "samlResponseBase64": "<b64>" }` |
| `POST /auth/ldap/bind` | Direct LDAP v3 / Active Directory authentication | Header `X-Device-Fingerprint`; JSON: `{ "dn", "password", "ldapHost?", "ldapPort?" }` |

---

## 2. Protected Zero-Trust Reverse Proxy (`/svc/*`)
- Every request to `/svc/<service>/*` requires:
  - `Authorization: Bearer <session-token>`
  - `X-Device-Fingerprint: <bound-device-id>`
  - Optional: `X-Device-Posture: diskEncrypted=true;osPatched=true`, `X-Geo-Country: <ISO-2>`
- Pipeline order: Threat Intel IP pre-filter -> Session & Device Binding -> Device Posture & Impossible Travel -> Canary Honeytoken Trap -> Rate Limit -> CISA KEV -> OWASP WAF (with `deepNormalize`) -> Default-Deny / JIT / Vendor Isolation -> Kubernetes API Guard -> UEBA -> Upstream Proxy + Inline DLP Masking.

---

## 3. Control Plane & Management APIs (Isolated Management Plane when `ZT_ADMIN_PORT` is set)
Authenticate using either `X-Admin-Key: <ZT_ADMIN_KEY>` or `POST /api/admin/login` (`HttpOnly; SameSite=Strict` cookie + `X-CSRF-Token` header on mutating requests).

| Method & Path | Description |
|---|---|
| `POST /api/admin/login` / `POST /api/admin/logout` | Cookie + CSRF admin session lifecycle |
| `GET /api/overview` | Full state: CA fingerprint, services, identities, sessions, JIT, alerts, TCP recordings, audit integrity |
| `POST /api/jit/request` | Operator submits a Just-In-Time (`JIT`) access request (uses Bearer token) |
| `POST /api/jit/decide` | Approve/deny `JIT` request (enforces No Self-Approval & Four-Eyes Dual-Control on `critical` tier) |
| `POST /api/services` / `DELETE /api/services` | Dynamically register or remove protected services in persistent storage |
| `GET/POST/DELETE /api/identities` | List, enroll (auto-generating Ed25519 keypair), or remove identities |
| `POST /api/kill-switch/session` | Revoke an active session immediately |
| `POST /api/kill-switch/identity` | Freeze or unfreeze an identity (revokes sessions, JIT, tunnels & broadcasts via Redis RESP) |
| `POST /api/kill-switch/service` | Isolate or restore a protected service route |
| `POST /api/tcp/tunnel` / `POST /api/tcp/close` / `GET /api/tcp/recordings` | Manage ephemeral `ssh-bastion`, `postgres` (`useTls`, `pgSslHandshake`), `mongodb` tunnels & recordings |
| `GET /api/hsm/status` / `POST /api/hsm/rotate` | Inspect sealed SoftHSM status or perform zero-downtime key rotation |
| `GET /api/threat-intel/status` / `POST /api/threat-intel/sync` | Inspect or dynamically sync malicious IP IoCs and CISA KEV signatures |
| `POST /api/egress/check` | Evaluate outbound host against Egress Allowlist |
| `GET /api/audit` / `GET /api/siem/export?format=json\|syslog` | Inspect SHA-256 audit chain or export SIEM feed |

---

## 4. `ztctl` Operator CLI Reference (`bin/ztctl.js`)
```bash
node bin/ztctl.js login  --url http://127.0.0.1:8443 --id op-01 --key data/op-01.private.pem
node bin/ztctl.js jit    --service legacy-border-db --minutes 15 --reason "Maintenance"
node bin/ztctl.js status --url http://127.0.0.1:9443 --admin-key "$ZT_ADMIN_KEY"
node bin/ztctl.js tunnel --url http://127.0.0.1:9443 --admin-key "$ZT_ADMIN_KEY" --protocol postgres --target 127.0.0.1:5432 --pg-ssl
node bin/ztctl.js kill   --url http://127.0.0.1:9443 --admin-key "$ZT_ADMIN_KEY" --identity compromised-01
```

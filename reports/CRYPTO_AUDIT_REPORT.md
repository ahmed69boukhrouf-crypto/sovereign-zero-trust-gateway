# Cryptographic Audit Report (`v1.5.0`)

**Scope:** `src/crypto/ca.js`, `src/crypto/hsm.js`, `src/crypto/tls.js`, `src/auth/oidc.js`, `src/auth/saml-ldap.js`, `src/gateway/server.js`  
**Methodologies Applied:**
- `crypto-spec-audit` (spec-to-code conformance, parameter transparency, claim hygiene)
- `crypto-mode-review` (AEAD domain separation, KDF parameters, nonce uniqueness, replay resistance)
- `crypto-constant-time-verify` (constant-time secret comparisons, zero length-oracle leakage, buffer zeroization)

---

## Audit Matrix

| Control / Property | Module(s) | Status | Verification / Hardening Applied |
| :--- | :--- | :--- | :--- |
| **Constant-Time Admin Key & CSRF Verification** | `src/gateway/server.js` | **PASS (Hardened)** | Replaced `===`/`!==` on `x-admin-key`, `x-csrf-token`, and `/api/admin/login` with SHA-256 digest + `crypto.timingSafeEqual` (zero length-oracle leakage) and zeroized temporary digest buffers. |
| **Constant-Time OIDC HS256 & LDAP Password Check** | `src/auth/oidc.js`, `src/auth/saml-ldap.js` | **PASS (Hardened)** | Uses `crypto.timingSafeEqual` for HMAC and `scrypt` password hashes; zeroizes derived/stored hash buffers in `finally`. |
| **AEAD At-Rest Key Wrapping (`AES-256-GCM`)** | `src/crypto/ca.js`, `src/crypto/hsm.js` | **PASS (Hardened)** | Unique 96-bit CSPRNG IV (`crypto.randomBytes(12)`) + unique 128-bit salt per write; added explicit domain-separated AAD (`sovereign-ca-v1`, `sovereign-hsm-v1`) and explicit `scrypt` KDF parameters `{ N: 16384, r: 8, p: 1 }`. |
| **Sensitive Key & Plaintext Buffer Zeroization** | `src/crypto/ca.js`, `src/crypto/hsm.js` | **PASS (Hardened)** | Derived `scrypt` AES keys and decrypted private-key `Buffer`s are zeroized (`buf.fill(0)`) inside `finally` blocks across both success and error paths. |
| **Private Key File Permissions** | `src/crypto/ca.js`, `src/crypto/hsm.js` | **PASS (Hardened)** | Persisted encrypted CA/HSM key files written with `mode: 0o600` (owner-only read/write). |
| **SAML 2.0 XML Signature Wrapping (XSW) & Replay** | `src/auth/saml-ldap.js` | **PASS (Hardened)** | Rejects responses containing multiple `<Assertion>` elements (`SAML_XSW_MULTIPLE_ASSERTIONS`) and enforces single-use SHA-256 assertion replay protection (`SAML_ASSERTION_REPLAY`). |
| **Asymmetric Signatures (`Ed25519`, `RS256/RSA-SHA256`)** | `src/crypto/ca.js`, `src/auth/oidc.js`, `src/auth/saml-ldap.js` | **PASS** | Uses Node.js OpenSSL `crypto.sign` / `crypto.verify` with strict algorithm allowlist (rejects `alg: none` and unknown algorithms). |
| **WebAuthn / FIDO2 Assertion Verification** | `src/crypto/ca.js` | **PASS** | Enforces single-use challenge consumption, strict `type === 'webauthn.get'`, origin verification, and signature over `authenticatorData \|\| SHA-256(clientDataJSON)`. |
| **HSM Key Isolation & Zero-Downtime Rotation** | `src/crypto/hsm.js` | **PASS** | Private keys sealed in JS private class fields (`#activePrivateKey`, `exportable: false`); retired public keys retained for grace-period verification. |

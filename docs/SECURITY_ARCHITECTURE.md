# Security Architecture & Threat Model (`STRIDE`)

## 1. Trust Boundaries
1. **Untrusted Edge -> Go High-Speed Data Plane (`:8444` / `:2222`):** Inspects raw HTTP/API traffic with sub-millisecond OWASP WAF (`deepNormalize`), adaptive Layer 7 IP auto-banning, and terminates SSH-2.0 encryption inside the bastion before forwarding authorized commands.
2. **Data Plane -> Sovereign Control Plane (`:8443`):** Enforces Threat Intel IP pre-filtering, Ed25519/WebAuthn/OIDC/SAML/LDAP authentication, device+IP session binding, Device Posture, Impossible Travel, Canary Honeytokens, Default-Deny JIT policy, Four-Eyes Dual-Control, Kubernetes API Guard, and Inline DLP PII masking.
3. **Isolated Management Plane (`ZT_ADMIN_PORT`, e.g. `127.0.0.1:9443`):** Strictly separates `/dashboard` and `/api/*` onto an internal-only listener, eliminating internet-exposed management plane attacks (`HTTP 403 MANAGEMENT_PLANE_ISOLATED` on public port).
4. **Control Plane -> Hidden Legacy / Internal Backends (`127.0.0.1` / Private VLAN):** Backends trust signed internal assertions (`X-ZT-Assertion`) and are unreachable directly from untrusted networks.

## 2. Cryptographic Primitives & Key Lifecycle
- **Session & Internal Identity Assertions:** `Ed25519` asymmetric signatures (short-lived tokens bound to IP + device fingerprint).
- **CA Key Persistence:** Encrypted at rest with `AES-256-GCM` + `scrypt` key derivation (`data/ca-key.enc.json`).
- **Sealed SoftHSM Vault:** Non-exportable private key closure with zero-downtime key rotation and grace-period verification.
- **Transport Security:** `TLS 1.2+` (`RSA-2048` X.509 v3 certificates) + native PostgreSQL 8-byte `SSLRequest` TLS upgrade.
- **Audit Integrity:** Append-only `SHA-256` hash-chained audit ledger (`prevHash || body -> hash`) detecting any 1-byte tampering.

## 3. STRIDE Threat Mitigations
| Threat | Mitigation in Sovereign Zero-Trust Gateway |
|---|---|
| **Spoofing** | Phishing-resistant `Ed25519` / `WebAuthn`, `OIDC RS256/JWKS`, `SAML 2.0`, `Device & IP Session Binding` |
| **Tampering** | `SHA-256` hash-chained audit logs, `MANIFEST.sha256` offline bundle verification, signed tokens |
| **Repudiation** | Full SSH/SQL/MongoDB transcript recording, `Session Replay Player`, RFC 5424 Syslog SIEM export |
| **Information Disclosure** | Inline DLP PII/secret masking, anti-bulk export cap, `Egress Allowlist`, `100% Air-Gapped` residency |
| **Denial of Service** | Go L7 adaptive Auto IP-Ban, sliding-window rate limits (`429`), 1MB payload cap (`413`), linear `O(n)` WAF normalization, `nftables` L3/L4 hardening |
| **Elevation of Privilege** | Default-Deny micro-segmentation, `JIT` access, No Self-Approval, Four-Eyes Dual-Control, `Vendor Isolation`, `K8s Guard`, `< 3ms` `Auto Kill-Switch` |

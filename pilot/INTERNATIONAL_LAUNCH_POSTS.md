# منشورات الإطلاق الدولي الجاهزة (`Hacker News`, `Reddit`, `Product Hunt`)

---

## 1. Hacker News (`Show HN`)
- **Title:** `Show HN: Sovereign Zero-Trust & Auto Kill-Switch Gateway (Go + Node, Air-Gapped)`
- **URL:** `https://ahmed69boukhrouf-crypto.github.io/sovereign-zero-trust-gateway/`
- **First Comment:**
> Hi HN! I built **Sovereign Zero-Trust Gateway (v1.3.0)** — an open-source, 100% on-premise / air-gapped Zero-Trust control plane + Go high-speed data plane for organizations that cannot route sensitive traffic through foreign cloud gateways.
>
> What's inside:
> - **Go Data Plane** (`sovereign-dataplane`) with sub-ms WAF, adaptive L7 auto IP-ban, and a real **SSH-2.0 Bastion** (`golang.org/x/crypto/ssh`) blocking destructive shell commands mid-stream.
> - **TLS-Terminated SQL Guard** (blocks `DROP TABLE` / `COPY TO PROGRAM` inside encrypted tunnels) + **Kubernetes API Guard** (`DELETE /namespaces`, `pods/exec`, cluster secrets).
> - **Identity & Federation:** Ed25519 challenge-response, WebAuthn/FIDO2, OIDC (`RS256/JWKS`), SAML 2.0, Direct LDAP v3, Just-In-Time (JIT) access, and Vendor Isolation.
> - **Auto Kill-Switch & Tamper-Evident Audit:** UEBA anomaly scoring revokes sessions/tunnels in <1ms, broadcasts over Redis RESP for multi-node HA, and logs to a SHA-256 hash chain with RFC 5424 Syslog export.
> - **Verification:** 142,231 Go native fuzzing executions (0 crashes), 10/10 NIST SP 800-207 & OWASP ASVS checks, CycloneDX 1.5 SBOM, CodeQL, and OpenSSF Scorecard live on GitHub.
>
> Interactive simulator: https://ahmed69boukhrouf-crypto.github.io/sovereign-zero-trust-gateway/  
> Repo: https://github.com/ahmed69boukhrouf-crypto/sovereign-zero-trust-gateway  
> Would love brutal security feedback and pentest reports!

---

## 2. Reddit (`r/cybersecurity`, `r/netsec`, `r/selfhosted`, `r/devops`)
- **Title:** `I built an open-source 100% Air-Gapped Zero-Trust Gateway (Go Data Plane + SSH-2.0 Bastion + TLS SQL Guard + K8s Guard + Auto Kill-Switch)`
- **Body:** (Use the same concise bullet list as `Show HN` above + link to the live interactive simulator and GitHub repo.)

---

## 3. Product Hunt
- **Tagline:** `100% On-Premise Zero-Trust Gateway, SSH/SQL Bastion & Auto Kill-Switch`
- **Links:** Live Simulator (`GitHub Pages`) + Release `v1.3.0` (`GitHub`).

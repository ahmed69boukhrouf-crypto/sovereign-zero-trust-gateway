# Enterprise Pilot Case Study — [Client Name]

- **Industry:** [Cybersecurity / Finance / IT Services / Public Sector]
- **Pilot Duration:** 14 Days (Zero-Risk Staging / Vendor Access Scope)
- **Deployment Mode:** 100% On-Premise (`Air-Gapped` / `Docker HA`)

## 1. Challenge
[Client Name] needed to secure external vendor access and legacy internal applications without routing sensitive traffic through foreign cloud gateways.

## 2. Deployed Solution
- **Sovereign Zero-Trust Gateway v1.3.0** (`Go Data Plane` + `Node Control Plane`)
- Enforced `Just-In-Time (JIT)` approvals, `OWASP Virtual Patching`, `SSH-2.0 Bastion`, and `SHA-256 Tamper-Evident Audit Chain`.

## 3. Measured 14-Day Pilot Results
- **Deployment Time:** `< 15 minutes`
- **Service Downtime:** `0 minutes (100% uptime)`
- **Unauthorized / Malicious Attempts Blocked:** `[X]` (SQLi / SSRF / Lateral Movement / Blocked SSH-SQL commands)
- **Audit Chain Integrity:** `100% Valid` (exported to client SIEM via Syslog)

## 4. Client Feedback
> "[Quote from CTO / CISO / IT Manager]" — **[Name, Title, Client Organization]**

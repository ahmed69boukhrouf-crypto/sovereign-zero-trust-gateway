# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.x`   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in **Sovereign Zero-Trust Gateway**, please report it responsibly:

1. **Do not open a public issue** with exploit details.
2. Use GitHub **Private Vulnerability Reporting** (Security -> Advisories -> Report a vulnerability) or contact the repository maintainer directly.
3. Include reproduction steps, affected component (`Node Control Plane`, `Go Data Plane`, `SSH Bastion`, or `Policy/Auth`), and impact assessment.

We aim to acknowledge reports within **24 hours** and release a verified fix or virtual patch within **72 hours** for critical issues.

## Open Security Audit & Bug Bounty Hall of Fame

We actively welcome ethical security researchers, independent pentesters, and university cybersecurity clubs (including Moroccan engineering & cybersecurity communities such as **1337, INPT, ENSIAS, EMI, UM6P**) to audit this repository.

- **In-Scope:** Node.js Control Plane (`src/`), Go Data Plane & SSH-2.0 Bastion (`go-dataplane/`), Auth/Federation (`WebAuthn`, `OIDC`, `SAML`, `LDAP`), and Virtual Patching WAF / SQL Guard / K8s Guard.
- **Recognition:** Validated findings receive public credit in our **Security Hall of Fame** below and an official signed **Security Audit Contributor Attestation**.

### Hall of Fame
- *(Be the first researcher to submit a valid security finding via GitHub Private Vulnerability Reporting!)*

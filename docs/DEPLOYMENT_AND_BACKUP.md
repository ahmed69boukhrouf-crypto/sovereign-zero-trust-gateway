# Air-Gapped Sovereign Deployment & Immutable Backup Guide (`v1.4.0`)

## 1. Prerequisites
- **Node.js 22+** (the Sovereign Control Plane runs with built-in `node:sqlite`, `node:crypto`, and `node:tls` for single-node air-gapped deployments; official `pg` driver is included for Multi-Node PostgreSQL HA).
- **Operating System:** Linux (recommended for production with `systemd` / `nftables`) or Windows Server.

## 2. Air-Gapped Offline Installation
1. Build the sovereign offline bundle on a staging/build workstation:
   ```bash
   npm run package:offline
   ```
2. Transfer `dist/sovereign-zt-offline-bundle` (or `sovereign-zt-offline-bundle-v1.4.0.zip` from GitHub Releases) to the isolated target server (e.g., `/opt/sovereign-zt`).
3. Verify cryptographic file integrity against `MANIFEST.sha256` before starting:
   - **Linux:**
     ```bash
     sha256sum -c MANIFEST.sha256
     ```
   - **Windows PowerShell:**
     ```powershell
     Get-Content MANIFEST.sha256 | ForEach-Object {
       $parts = $_ -split '\s+'; $actual = (Get-FileHash $parts[1] -Algorithm SHA256).Hash.ToLower()
       if ($actual -ne $parts[0]) { throw "Integrity mismatch: $($parts[1])" }
     }
     "All files verified OK"
     ```
4. Configure required environment variables before launch:
   - `ZT_ADMIN_KEY`: Strong random secret key (replace default immediately).
   - `ZT_TLS=true`: Enable HTTPS / TLS 1.2+ with auto-generated X.509 certificate.
   - `ZT_ADMIN_PORT=9443`: Optional dedicated internal port to isolate the Management Plane (`/dashboard`, `/api/*`) from the public proxy port.
   - `ZT_HOST=0.0.0.0` and `ZT_PORT=8443`: Public proxy listener.
   - `ZT_AUDIT_LOG=/var/log/sovereign-zt/audit.jsonl`: Persistent tamper-evident audit chain path.
5. Start the service:
   - **Windows:** `.\start-sovereign.ps1`
   - **Linux (`systemd`):** Copy `sovereign-zt.service` to `/etc/systemd/system/` and run `systemctl enable --now sovereign-zt`.

## 3. Legacy Backend Isolation
- Bind all legacy internal services strictly to `127.0.0.1` or a private internal VLAN reachable only by the Sovereign Zero-Trust Gateway host.
- Enforce host firewall rules (`nftables` / `iptables` / Windows Firewall) to block any direct external access to backend ports. See [`DDOS_AND_EDGE_HARDENING.md`](DDOS_AND_EDGE_HARDENING.md) for production `sysctl` and `nftables` rules.

## 4. Immutable Backup & Recovery Plan
1. **Daily Backup Scope:**
   - Persistent SQLite database (`data/sovereign.db`) or PostgreSQL dump (`pg_dump`).
   - Encrypted CA key material (`data/ca-key.enc.json`) and TLS certificates (`data/certs/`).
   - Hash-chained audit log (`data/audit.jsonl`).
2. **Offline / WORM Storage:**
   - Archive backups to immutable read-only (`WORM`) or offline storage accompanied by `SHA-256` checksums.
3. **Post-Recovery Verification:**
   - After restoring a node, run `npm test`, `npm run security:redteam`, and `npm run test:gauntlet` before re-enabling production traffic.

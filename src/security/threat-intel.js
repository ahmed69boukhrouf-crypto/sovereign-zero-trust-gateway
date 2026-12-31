import fs from 'node:fs';

/**
 * v1.3.0: Threat Intelligence & CISA KEV Feed Engine (Air-Gapped & Online Compatible).
 * Blocks known malicious IPs (IoCs) and tracks active CISA Known Exploited Vulnerabilities (KEV)
 * signatures dynamically without restarting the gateway.
 */
export class ThreatIntelEngine {
  constructor() {
    this.blockedIps = new Map(); // ip -> { source, reason, addedAt }
    this.kevSignatures = new Map(); // cveId -> { pattern: RegExp, description }
    this.lastSyncedAt = null;

    // Built-in baseline CISA KEV high-priority signatures (pre-compiled static regexes)
    this.loadFeed({
      source: 'sovereign-baseline-kev',
      maliciousIps: ['198.51.100.66', '203.0.113.99'], // RFC 5737 test threat IoCs
      kevPatterns: [
        {
          cveId: 'CVE-2021-44228',
          matchSubstring: '${jndi:',
          description: 'Apache Log4Shell RCE',
        },
        {
          cveId: 'CVE-2024-3400',
          matchSubstring: '/ssl-vpn/hipreport.esp',
          description: 'PAN-OS GlobalProtect Command Injection Probe',
        },
        {
          cveId: 'CVE-2023-46805',
          matchSubstring: '/api/v1/totp/user-backup-code',
          description: 'Ivanti Connect Secure Auth Bypass Probe',
        },
      ],
    });
  }

  /**
   * Load or merge a Threat Intelligence feed (from Admin API or offline air-gapped JSON file).
   * Uses safe literal case-insensitive substring matching (immune to ReDoS / regex injection).
   */
  loadFeed({ source = 'custom-feed', maliciousIps = [], kevPatterns = [] } = {}) {
    const now = new Date().toISOString();
    if (Array.isArray(maliciousIps)) {
      for (const ip of maliciousIps) {
        const cleaned = String(ip || '').trim();
        if (cleaned) {
          this.blockedIps.set(cleaned, { source, reason: 'THREAT_INTEL_IOC', addedAt: now });
        }
      }
    }
    if (Array.isArray(kevPatterns)) {
      for (const kev of kevPatterns) {
        if (!kev || typeof kev !== 'object') continue;
        const needle = String(kev.matchSubstring || kev.regex || '').trim().toLowerCase();
        if (!kev.cveId || !needle) continue;
        this.kevSignatures.set(kev.cveId, {
          cveId: kev.cveId,
          needle,
          description: kev.description || kev.cveId,
          source,
        });
      }
    }
    this.lastSyncedAt = now;
    return this.status();
  }

  loadFromOfflineFile(filePath) {
    const data = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    return this.loadFeed(data);
  }

  checkIp(clientIp) {
    const hit = this.blockedIps.get(String(clientIp || '').trim());
    if (hit) return { blocked: true, ...hit };
    return { blocked: false };
  }

  checkKevSignatures(urlAndBody) {
    const raw = String(urlAndBody || '');
    let decoded = raw;
    for (let i = 0; i < 3; i++) {
      try {
        const next = decodeURIComponent(decoded);
        if (next === decoded) break;
        decoded = next;
      } catch {
        break;
      }
    }
    const hayRaw = raw.toLowerCase();
    const hayDecoded = decoded.toLowerCase();
    for (const kev of this.kevSignatures.values()) {
      if (hayRaw.includes(kev.needle) || hayDecoded.includes(kev.needle)) {
        return { blocked: true, cveId: kev.cveId, description: kev.description };
      }
    }
    return { blocked: false };
  }

  status() {
    return {
      blockedIpsCount: this.blockedIps.size,
      kevSignaturesCount: this.kevSignatures.size,
      lastSyncedAt: this.lastSyncedAt,
    };
  }
}

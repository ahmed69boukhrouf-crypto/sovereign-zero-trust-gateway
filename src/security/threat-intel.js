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

    // Built-in baseline CISA KEV high-priority signatures
    this.loadFeed({
      source: 'sovereign-baseline-kev',
      maliciousIps: ['198.51.100.66', '203.0.113.99'], // RFC 5737 test threat IoCs
      kevPatterns: [
        {
          cveId: 'CVE-2021-44228',
          regex: '\\$\\{jndi:(ldap|rmi|dns)://',
          description: 'Apache Log4Shell RCE',
        },
        {
          cveId: 'CVE-2024-3400',
          regex: '/ssl-vpn/hipreport\\.esp',
          description: 'PAN-OS GlobalProtect Command Injection Probe',
        },
        {
          cveId: 'CVE-2023-46805',
          regex: '/api/v1/totp/user-backup-code/\\.\\./\\.\\./system/',
          description: 'Ivanti Connect Secure Auth Bypass Probe',
        },
      ],
    });
  }

  /**
   * Load or merge a Threat Intelligence feed (from Admin API or offline air-gapped JSON file).
   */
  loadFeed({ source = 'custom-feed', maliciousIps = [], kevPatterns = [] } = {}) {
    const now = new Date().toISOString();
    for (const ip of maliciousIps) {
      this.blockedIps.set(String(ip).trim(), { source, reason: 'THREAT_INTEL_IOC', addedAt: now });
    }
    for (const kev of kevPatterns) {
      if (!kev.cveId || !kev.regex) continue;
      this.kevSignatures.set(kev.cveId, {
        cveId: kev.cveId,
        pattern: new RegExp(kev.regex, 'i'),
        description: kev.description || kev.cveId,
        source,
      });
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
    for (const kev of this.kevSignatures.values()) {
      if (kev.pattern.test(urlAndBody)) {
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

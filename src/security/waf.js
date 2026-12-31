import path from 'node:path';

/**
 * Phase 3: Virtual Patching (Lightweight WAF) & Sliding-Window Rate Limiter.
 * Protects Legacy & API backends from SQLi, XSS, Path Traversal, SSRF, and Command Injection
 * without modifying the underlying legacy application.
 */

const WAF_RULES = [
  {
    id: 'WAF-SQLI-01',
    category: 'SQL_INJECTION',
    severity: 'critical',
    riskPoints: 45,
    pattern: /(?:\b(?:union\s+select|insert\s+into|drop\s+table|or\s+1\s*=\s*1)\b|\bselect\s+[a-z0-9_*,.\s]{1,80}\bfrom\b|'--|--\s|;\s*drop\b)/i,
  },
  {
    id: 'WAF-XSS-01',
    category: 'XSS',
    severity: 'high',
    riskPoints: 35,
    pattern: /(<script\b|javascript:|onerror\s*=|onload\s*=|<iframe\b)/i,
  },
  {
    id: 'WAF-XXE-01',
    category: 'XXE_INJECTION',
    severity: 'critical',
    riskPoints: 50,
    pattern: /(?:<!DOCTYPE\s+[^>\[]{1,120}\[|<!ENTITY\s+\w+\s+SYSTEM\b)/i,
  },
  {
    id: 'WAF-TRAVERSAL-01',
    category: 'PATH_TRAVERSAL',
    severity: 'critical',
    riskPoints: 45,
    pattern: /(\.\.[\/\\]|%2e%2e%2f|%2e%2e\\|\/etc\/passwd|c:\\windows\\win\.ini)/i,
  },
  {
    id: 'WAF-SSRF-01',
    category: 'SSRF',
    severity: 'critical',
    riskPoints: 50,
    pattern: /(169\.254\.169\.254|metadata\.google\.internal|file:\/\/|gopher:\/\/)/i,
  },
  {
    id: 'WAF-CMDI-01',
    category: 'COMMAND_INJECTION',
    severity: 'critical',
    riskPoints: 50,
    pattern: /(;|\||&&|\$\(|\`)\s*(cat|ls|whoami|id|curl|wget|powershell|cmd\.exe|nc\b|bash\b)/i,
  },
  // OWASP CRS extended rule set
  {
    id: 'WAF-JNDI-01',
    category: 'LOG4SHELL_JNDI',
    severity: 'critical',
    riskPoints: 60,
    pattern: /\$\{\s*(jndi|lower|upper)\s*:/i,
  },
  {
    id: 'WAF-PROTO-01',
    category: 'PROTOTYPE_POLLUTION',
    severity: 'high',
    riskPoints: 40,
    pattern: /(__proto__|constructor\s*\[\s*['"]prototype['"]\s*\]|prototype\s*\.)/i,
  },
  {
    id: 'WAF-LDAP-01',
    category: 'LDAP_INJECTION',
    severity: 'high',
    riskPoints: 35,
    pattern: /(\)\(\|\(|\*\)\(|&\(\w+=)/,
  },
  {
    id: 'WAF-SCANNER-01',
    category: 'AUTOMATED_SCANNER',
    severity: 'medium',
    riskPoints: 25,
    pattern: /(sqlmap|nikto|acunetix|masscan|nessus|zgrab)/i,
  },
];

/**
 * Deep Anti-Bypass Normalization:
 * - Iteratively URL-decodes up to 3 rounds (defeats double/triple encoding like %252e%252e%252f)
 * - Strips null bytes and inline SQL block comments (defeats obfuscated UNION SELECT)
 * - Collapses obfuscated whitespace
 */
function stripBlockCommentsLinear(str, replacement = ' ') {
  let out = '';
  let i = 0;
  while (i < str.length) {
    const start = str.indexOf('/*', i);
    if (start === -1) {
      out += str.slice(i);
      break;
    }
    out += str.slice(i, start);
    const end = str.indexOf('*/', start + 2);
    if (end === -1) {
      // Do not drop the remainder when /* is unclosed
      out += str.slice(start);
      break;
    }
    out += replacement;
    i = end + 2;
  }
  return out;
}

function decodeUpTo3(input) {
  let s = String(input || '');
  for (let i = 0; i < 3; i++) {
    try {
      const dec = decodeURIComponent(s);
      if (dec === s) break;
      s = dec;
    } catch {
      break;
    }
  }
  return s;
}

export function deepNormalize(input) {
  const s = decodeUpTo3(input);
  return stripBlockCommentsLinear(s.split('\u0000').join(''), ' ').replace(/[\r\n\t]+/g, ' ');
}

function deepNormalizeCollapsed(input) {
  const s = decodeUpTo3(input);
  return stripBlockCommentsLinear(s.split('\u0000').join(''), '').replace(/[\r\n\t]+/g, ' ');
}

export class VirtualPatchingWaf {
  constructor(config) {
    this.windowMs = config.rateLimit.windowMs;
    this.maxRequests = config.rateLimit.maxRequests;
    this.mode = config.wafMode || process.env.ZT_WAF_MODE || 'block'; // 'block' | 'monitor'
    this.allowlistPaths = Array.isArray(config.wafAllowlistPaths) ? config.wafAllowlistPaths : [];
    this.buckets = new Map(); // key -> array of timestamps
  }

  /**
   * Sliding-window rate limit check per key (sessionId or IP).
   */
  checkRateLimit(key) {
    const now = Date.now();
    const cutoff = now - this.windowMs;
    if (this.buckets.size > 2000) {
      for (const [k, list] of this.buckets.entries()) {
        const fresh = list.filter((ts) => ts > cutoff);
        if (fresh.length === 0) {
          this.buckets.delete(k);
        } else {
          this.buckets.set(k, fresh);
        }
      }
      if (this.buckets.size > 2000) {
        const excess = this.buckets.size - 2000;
        let removed = 0;
        for (const k of this.buckets.keys()) {
          this.buckets.delete(k);
          if (++removed >= excess) break;
        }
      }
    }
    const timestamps = (this.buckets.get(key) || []).filter((ts) => ts > cutoff);
    timestamps.push(now);
    this.buckets.set(key, timestamps);

    if (timestamps.length > this.maxRequests) {
      return {
        allowed: false,
        count: timestamps.length,
        limit: this.maxRequests,
        riskPoints: 30,
      };
    }
    return { allowed: true, count: timestamps.length, limit: this.maxRequests, riskPoints: 0 };
  }

  /**
   * Inspect URL, query string, headers, and body against virtual-patching WAF signatures.
   * Supports `monitor` (dry-run) mode and `wafAllowlistPaths` to prevent false positives.
   */
  inspectRequest({ url, headers = {}, body = '' }) {
    const rawPathname = String(url || '').split('?')[0];
    const norm = path.posix.normalize(decodeUpTo3(rawPathname));
    if (
      this.allowlistPaths.some((prefix) => {
        let p = path.posix.normalize(String(prefix || ''));
        while (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1);
        p = p || '/';
        return norm === p || norm.startsWith(p === '/' ? '/' : `${p}/`);
      })
    ) {
      return { blocked: false, allowlisted: true, riskPoints: 0 };
    }

    const normalizedUrl = deepNormalize(url);
    const collapsedUrl = deepNormalizeCollapsed(url);
    const normalizedBody = deepNormalize(body);
    const collapsedBody = deepNormalizeCollapsed(body);

    const suspiciousHeaders = [
      headers['x-forwarded-host'] || '',
      headers['referer'] || '',
      headers['user-agent'] || '',
    ].join(' ');

    const targets = [
      { source: 'url', value: url },
      { source: 'normalized_url', value: normalizedUrl },
      { source: 'collapsed_url', value: collapsedUrl },
      { source: 'headers', value: suspiciousHeaders },
      { source: 'body', value: body },
      { source: 'normalized_body', value: normalizedBody },
      { source: 'collapsed_body', value: collapsedBody },
    ];

    for (const target of targets) {
      if (!target.value) continue;
      for (const rule of WAF_RULES) {
        if (rule.pattern.test(target.value)) {
          if (this.mode === 'monitor') {
            return {
              blocked: false,
              monitored: true,
              ruleId: rule.id,
              category: rule.category,
              severity: rule.severity,
              riskPoints: 0,
              matchedIn: target.source,
            };
          }
          return {
            blocked: true,
            monitored: false,
            ruleId: rule.id,
            category: rule.category,
            severity: rule.severity,
            riskPoints: rule.riskPoints,
            matchedIn: target.source,
          };
        }
      }
    }

    return { blocked: false, monitored: false, riskPoints: 0 };
  }
}

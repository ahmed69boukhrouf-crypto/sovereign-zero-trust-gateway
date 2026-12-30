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
    pattern: /(\b(union\s+select|select\s+.*\s+from|insert\s+into|drop\s+table|or\s+1\s*=\s*1|'--|--\s|;\s*drop)\b)/i,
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
    pattern: /(<!DOCTYPE\s+[^>]*\[|<!ENTITY\s+\w+\s+SYSTEM\b)/i,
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

export class VirtualPatchingWaf {
  constructor(config) {
    this.windowMs = config.rateLimit.windowMs;
    this.maxRequests = config.rateLimit.maxRequests;
    this.buckets = new Map(); // key -> array of timestamps
  }

  /**
   * Sliding-window rate limit check per key (sessionId or IP).
   */
  checkRateLimit(key) {
    const now = Date.now();
    const cutoff = now - this.windowMs;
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
   */
  inspectRequest({ url, headers = {}, body = '' }) {
    let decodedUrl = url;
    try {
      decodedUrl = decodeURIComponent(url);
    } catch {
      // Keep raw URL if malformed percent-encoding
    }

    const suspiciousHeaders = [
      headers['x-forwarded-host'] || '',
      headers['referer'] || '',
      headers['user-agent'] || '',
    ].join(' ');

    const targets = [
      { source: 'url', value: url },
      { source: 'decoded_url', value: decodedUrl },
      { source: 'headers', value: suspiciousHeaders },
      { source: 'body', value: body },
    ];

    for (const target of targets) {
      if (!target.value) continue;
      for (const rule of WAF_RULES) {
        if (rule.pattern.test(target.value)) {
          return {
            blocked: true,
            ruleId: rule.id,
            category: rule.category,
            severity: rule.severity,
            riskPoints: rule.riskPoints,
            matchedIn: target.source,
          };
        }
      }
    }

    return { blocked: false, riskPoints: 0 };
  }
}

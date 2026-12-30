export const DEFAULT_CONFIG = {
  gatewayPort: Number(process.env.ZT_PORT || 8443),
  gatewayHost: process.env.ZT_HOST || '127.0.0.1',
  legacyPort: Number(process.env.LEGACY_PORT || 9001),
  sessionTtlMs: 15 * 60 * 1000, // 15 minutes short-lived session
  certTtlMs: 10 * 60 * 1000, // 10 minutes ephemeral internal cert
  riskKillThreshold: 70, // Auto Kill-Switch triggers at >= 70
  rateLimit: {
    windowMs: 10 * 1000,
    maxRequests: 30,
  },
  auditLogPath: process.env.ZT_AUDIT_LOG || 'data/audit.jsonl',
  adminApiKey: process.env.ZT_ADMIN_KEY || 'sovereign-admin-local-key',

  // Protected internal / legacy services (hidden from direct public access)
  services: {
    'legacy-border-db': {
      id: 'legacy-border-db',
      name: 'Legacy Border & Civil Registry',
      prefix: '/svc/border',
      target: `http://127.0.0.1:${Number(process.env.LEGACY_PORT || 9001)}`,
      tier: 'critical',
      requireJit: true,
      allowedRoles: ['admin', 'operator'],
    },
    'vendor-api': {
      id: 'vendor-api',
      name: 'Isolated Vendor Integration API',
      prefix: '/svc/vendor',
      target: `http://127.0.0.1:${Number(process.env.LEGACY_PORT || 9001)}`,
      tier: 'vendor-isolated',
      requireJit: true,
      allowedRoles: ['admin', 'vendor'],
    },
    'internal-portal': {
      id: 'internal-portal',
      name: 'Internal Operations Portal',
      prefix: '/svc/portal',
      target: `http://127.0.0.1:${Number(process.env.LEGACY_PORT || 9001)}`,
      tier: 'standard',
      requireJit: false,
      allowedRoles: ['admin', 'operator', 'auditor'],
    },
  },

  // Egress allowlist (prevents compromised services from exfiltrating to arbitrary external hosts)
  egressAllowlist: [
    '127.0.0.1',
    'localhost',
    'updates.internal.gov.local',
    'siem.internal.gov.local',
  ],
};

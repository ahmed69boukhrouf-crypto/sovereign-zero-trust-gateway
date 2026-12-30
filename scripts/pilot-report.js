import fs from 'node:fs';
import path from 'node:path';
import { SovereignStore } from '../src/storage/db.js';
import { TamperEvidentAuditLogger } from '../src/audit/logger.js';

/**
 * Step 4 Tool: Generates an Executive Field Pilot Report directly from the live SQLite database
 * to hand over to the client's CTO / CISO at the end of a 14-day Pilot.
 */
function generatePilotExecutiveReport() {
  const dbPath = process.env.ZT_DB_PATH || 'data/sovereign.db';
  const clientName = process.env.PILOT_CLIENT || 'Pilot Organization';
  const hasDb = fs.existsSync(dbPath);

  let identities = [];
  let sessions = [];
  let jitRequests = [];
  let alerts = [];
  let recordings = [];
  let services = [];
  let auditEntries = [];
  let auditIntegrity = { valid: true, totalEntries: 0 };

  if (hasDb) {
    const store = new SovereignStore(dbPath);
    identities = store.loadIdentities();
    sessions = store.loadSessions();
    jitRequests = store.loadJitRequests();
    alerts = store.loadAlerts(500);
    recordings = store.listTcpRecordings(100);
    services = store.loadServices();
    const audit = new TamperEvidentAuditLogger(null, store);
    auditEntries = audit.entries;
    auditIntegrity = audit.verifyChain();
    store.close();
  }

  const autoContainedCount = alerts.filter((a) => a.autoContained).length;
  const blockedWafCount = alerts.filter((a) => String(a.signalType).startsWith('WAF_')).length;
  const revokedSessions = sessions.filter((s) => s.status === 'revoked').length;

  const md = `# Field Pilot Executive Security Report — ${clientName}

**Generated:** ${new Date().toISOString()}  
**Source Database:** \`${dbPath}\` (${hasDb ? 'Live Data' : 'Fresh / No DB yet'})

---

## 1. Pilot Key Metrics (KPIs)

| Metric | Observed Value |
|---|---|
| Protected Dynamic Services | **${services.length}** |
| Enrolled Identities | **${identities.length}** |
| Total Zero-Trust Sessions Issued | **${sessions.length}** (${revokedSessions} revoked) |
| Just-In-Time (JIT) Requests Handled | **${jitRequests.length}** |
| Security Alerts Detected | **${alerts.length}** (${blockedWafCount} WAF virtual-patch blocks) |
| Auto Kill-Switch Containments | **${autoContainedCount}** |
| Recorded SSH / SQL Sessions | **${recordings.length}** |
| Audit Chain Integrity (SHA-256) | **${auditIntegrity.valid ? 'VALID (Tamper-Free)' : 'BROKEN'}** (${auditEntries.length} entries) |

---

## 2. Executive Recommendations
1. Review any blocked requests in the Audit Log to tune WAF sensitivity for legacy endpoints.
2. Enforce \`ZT_TLS=true\` and hardware \`FIDO2/WebAuthn\` or \`OIDC/SAML\` SSO for all administrative identities.
3. Schedule automated daily offline backups of \`${dbPath}\` and \`data/ca-key.enc.json\`.
4. Proceed to Production Multi-Node HA (\`docker-compose.ha.yml\` with \`PostgreSQL 16\` + \`Redis 7\` + \`Go Data Plane\`).
`;

  fs.mkdirSync('reports', { recursive: true });
  const outPath = path.resolve('reports', 'PILOT_EXECUTIVE_REPORT.md');
  fs.writeFileSync(outPath, md, 'utf8');
  console.log(`=== Field Pilot Executive Report Generated ===`);
  console.log(`Output: ${outPath}`);
  console.log(`Identities: ${identities.length} | Sessions: ${sessions.length} | Alerts: ${alerts.length} | Audit Valid: ${auditIntegrity.valid}`);
}

generatePilotExecutiveReport();

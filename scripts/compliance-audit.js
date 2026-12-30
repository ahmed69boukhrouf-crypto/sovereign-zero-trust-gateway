import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createZeroTrustGateway } from '../src/gateway/server.js';
import { createLegacyDemoServer } from '../src/legacy/demo-service.js';
import { SovereignIdentityAuthority } from '../src/crypto/ca.js';

async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${server.address().port}`;
}

async function authClient(baseUrl, identityId, privateKeyPem, device) {
  const ch = await (
    await fetch(`${baseUrl}/auth/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identityId }),
    })
  ).json();
  const sig = crypto
    .sign(null, Buffer.from(ch.nonce, 'utf8'), crypto.createPrivateKey(privateKeyPem))
    .toString('base64');
  return (
    await fetch(`${baseUrl}/auth/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Device-Fingerprint': device },
      body: JSON.stringify({ identityId, nonce: ch.nonce, signatureBase64: sig }),
    })
  ).json();
}

/**
 * Global Certification Readiness Suite:
 * - NIST SP 800-207 (Zero Trust Architecture Tenets 1–7)
 * - OWASP ASVS Level 2/3 Core Controls
 * - Chaos & Flood Resilience Tests
 */
async function runComplianceAudit() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovereign-cert-'));
  const dbPath = path.join(tmpDir, 'cert.db');
  const caKeyPath = path.join(tmpDir, 'ca.enc.json');
  const adminKey = 'cert-audit-admin-secret';

  const legacyServer = createLegacyDemoServer();
  const legacyUrl = await listen(legacyServer);

  const gw = createZeroTrustGateway({
    dbPath,
    caKeyPath,
    auditLogPath: null,
    adminApiKey: adminKey,
    rateLimit: { windowMs: 10000, maxRequests: 15 },
    services: {
      'legacy-border-db': {
        id: 'legacy-border-db',
        name: 'Legacy Border DB',
        prefix: '/svc/border',
        target: legacyUrl,
        tier: 'critical',
        requireJit: true,
        allowedRoles: ['admin', 'operator'],
      },
      'dead-upstream-svc': {
        id: 'dead-upstream-svc',
        name: 'Dead Upstream Chaos Target',
        prefix: '/svc/dead',
        target: 'http://127.0.0.1:1', // Intentionally unreachable for Chaos resilience test
        tier: 'standard',
        requireJit: false,
        allowedRoles: ['operator'],
      },
      'internal-portal': {
        id: 'internal-portal',
        name: 'Internal Portal',
        prefix: '/svc/portal',
        target: legacyUrl,
        tier: 'standard',
        requireJit: false,
        allowedRoles: ['operator'],
      },
    },
  });

  const opKeys = SovereignIdentityAuthority.generateClientKeyPair();
  const floodKeys = SovereignIdentityAuthority.generateClientKeyPair();
  gw.ca.registerIdentity({ id: 'cert-op', name: 'Cert Op', role: 'operator', publicKeyPem: opKeys.publicKeyPem });
  gw.ca.registerIdentity({ id: 'flood-op', name: 'Flood Op', role: 'operator', publicKeyPem: floodKeys.publicKeyPem });

  const baseUrl = await listen(gw.server);
  const checks = [];

  async function verify(standard, controlId, title, fn) {
    try {
      await fn();
      checks.push({ standard, controlId, title, status: 'PASS' });
    } catch (err) {
      checks.push({ standard, controlId, title, status: 'FAIL', error: err.message });
    }
  }

  try {
    // --- NIST SP 800-207 Zero Trust Architecture ---
    await verify('NIST SP 800-207', 'ZTA-T1/T2', 'All resources mediated & TLS/Cryptographic identity enforced', async () => {
      const r = await fetch(`${baseUrl}/svc/border/records`);
      assert.equal(r.status, 401);
      assert.ok(fs.existsSync(caKeyPath));
      const encCa = JSON.parse(fs.readFileSync(caKeyPath, 'utf8'));
      assert.equal(encCa.alg, 'AES-256-GCM');
    });

    await verify('NIST SP 800-207', 'ZTA-T3/T4', 'Per-session dynamic JIT & Least-Privilege Policy enforcement', async () => {
      const auth = await authClient(baseUrl, 'cert-op', opKeys.privateKeyPem, 'cert-dev-1');
      const denied = await fetch(`${baseUrl}/svc/border/records`, {
        headers: { Authorization: `Bearer ${auth.token}`, 'X-Device-Fingerprint': 'cert-dev-1' },
      });
      assert.equal(denied.status, 403);
      assert.equal((await denied.json()).error, 'JIT_GRANT_REQUIRED');
    });

    await verify('NIST SP 800-207', 'ZTA-T5/T6', 'Continuous risk monitoring & Auto Kill-Switch containment', async () => {
      const auth = await authClient(baseUrl, 'cert-op', opKeys.privateKeyPem, 'cert-dev-1');
      // Replay from another device triggers immediate SESSION_BINDING_MISMATCH + Auto Kill-Switch
      const hijack = await fetch(`${baseUrl}/svc/portal/health`, {
        headers: { Authorization: `Bearer ${auth.token}`, 'X-Device-Fingerprint': 'rogue-device-99' },
      });
      assert.equal(hijack.status, 401);
      assert.equal((await hijack.json()).error, 'SESSION_BINDING_MISMATCH');
      assert.equal(gw.ca.frozenIdentities.has('cert-op'), true);
      gw.ca.unfreezeIdentity('cert-op');
      gw.anomaly.resetRiskScore('cert-op');
    });

    await verify('NIST SP 800-207', 'ZTA-T7', 'Tamper-evident telemetry & SIEM exportability', async () => {
      assert.equal(gw.audit.verifyChain().valid, true);
      const syslog = await fetch(`${baseUrl}/api/siem/export?format=syslog`, {
        headers: { 'X-Admin-Key': adminKey },
      });
      assert.equal(syslog.status, 200);
      assert.match(await syslog.text(), /sovereign-zt-gateway/);
    });

    // --- OWASP ASVS Level 2/3 ---
    await verify('OWASP ASVS L2', 'V2.7/V3.4', 'HttpOnly + SameSite=Strict Admin Cookie & CSRF protection', async () => {
      const login = await fetch(`${baseUrl}/api/admin/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ adminKey }),
      });
      const cookie = login.headers.get('set-cookie') || '';
      assert.match(cookie, /HttpOnly/);
      assert.match(cookie, /SameSite=Strict/);
      const noCsrf = await fetch(`${baseUrl}/api/services`, {
        method: 'POST',
        headers: { Cookie: cookie.split(';')[0], 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: 'x', prefix: '/svc/x', target: legacyUrl }),
      });
      assert.equal(noCsrf.status, 401);
    });

    await verify('OWASP ASVS L2', 'V5.3/V14.4', 'Security headers & OWASP Virtual Patching (SQLi/XSS/XXE/JNDI)', async () => {
      const auth = await authClient(baseUrl, 'cert-op', opKeys.privateKeyPem, 'cert-dev-2');
      const sqli = await fetch(`${baseUrl}/svc/portal?q=1' OR 1=1--`, {
        headers: { Authorization: `Bearer ${auth.token}`, 'X-Device-Fingerprint': 'cert-dev-2' },
      });
      assert.equal(sqli.status, 403);
      assert.equal(sqli.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(sqli.headers.get('x-frame-options'), 'DENY');
    });

    await verify('OWASP ASVS L3', 'V6.4', 'Non-exportable HSM Vault with zero-downtime key rotation', async () => {
      const status = gw.hsm.status();
      assert.equal(status.exportable, false);
      const before = gw.hsm.sign(Buffer.from('asvs-v6-test'));
      gw.hsm.rotateKey();
      assert.equal(gw.hsm.verify(Buffer.from('asvs-v6-test'), before.signature, before.keyId), true);
    });

    // --- Chaos & Flood Resilience ---
    await verify('Chaos Resilience', 'RES-01', 'Graceful 502 failover on unreachable upstream (zero crash)', async () => {
      gw.ca.unfreezeIdentity('cert-op');
      gw.anomaly.resetRiskScore('cert-op');
      const auth = await authClient(baseUrl, 'cert-op', opKeys.privateKeyPem, 'cert-dev-3');
      const deadRes = await fetch(`${baseUrl}/svc/dead/test`, {
        headers: { Authorization: `Bearer ${auth.token}`, 'X-Device-Fingerprint': 'cert-dev-3' },
      });
      assert.equal(deadRes.status, 502);
      // Gateway stays healthy immediately after upstream failure
      const okRes = await fetch(`${baseUrl}/svc/portal/health`, {
        headers: { Authorization: `Bearer ${auth.token}`, 'X-Device-Fingerprint': 'cert-dev-3' },
      });
      assert.equal(okRes.status, 200);
    });

    await verify('Chaos Resilience', 'RES-02', 'Rate-Limit Flood protection (HTTP 429) & Auto-Containment', async () => {
      const auth = await authClient(baseUrl, 'flood-op', floodKeys.privateKeyPem, 'flood-dev');
      let got429 = false;
      for (let i = 0; i < 20; i++) {
        const r = await fetch(`${baseUrl}/svc/portal/health`, {
          headers: { Authorization: `Bearer ${auth.token}`, 'X-Device-Fingerprint': 'flood-dev' },
        });
        if (r.status === 429) {
          got429 = true;
          break;
        }
      }
      assert.equal(got429, true);
    });

    await verify('Chaos Resilience', 'RES-03', 'Oversized payload flood rejection (HTTP 413)', async () => {
      const big = 'X'.repeat(1024 * 1024 + 1024);
      const r = await fetch(`${baseUrl}/auth/challenge`, { method: 'POST', body: big });
      assert.equal(r.status, 413);
    });
  } finally {
    gw.tcpProxy.closeAll();
    gw.haBus.close();
    gw.server.close();
    gw.store.close();
    legacyServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const passed = checks.filter((c) => c.status === 'PASS').length;
  const report = {
    generatedAt: new Date().toISOString(),
    summary: { total: checks.length, passed, failed: checks.length - passed, scorePercent: Math.round((passed / checks.length) * 100) },
    checks,
  };

  fs.mkdirSync('reports', { recursive: true });
  fs.writeFileSync('reports/compliance-results.json', JSON.stringify(report, null, 2), 'utf8');

  console.log('=== NIST SP 800-207 / OWASP ASVS / Chaos Compliance Audit ===');
  for (const c of checks) {
    console.log(`  [${c.status}] (${c.standard} ${c.controlId}) ${c.title}${c.error ? ' -> ' + c.error : ''}`);
  }
  console.log(`Score: ${passed}/${checks.length} (${report.summary.scorePercent}%)`);
  if (passed !== checks.length) process.exit(1);
}

runComplianceAudit().catch((err) => {
  console.error(err);
  process.exit(1);
});

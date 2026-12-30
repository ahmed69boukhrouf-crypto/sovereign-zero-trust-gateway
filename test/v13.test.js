import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import { createZeroTrustGateway } from '../src/gateway/server.js';
import { createLegacyDemoServer } from '../src/legacy/demo-service.js';
import { SovereignIdentityAuthority } from '../src/crypto/ca.js';

async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${server.address().port}`;
}

test('v1.3.0 Upgrades: TLS-Terminated SQL Guard, Kubernetes API Guard, & Threat Intelligence / CISA KEV Feed', async (t) => {
  const legacyServer = createLegacyDemoServer();
  const legacyUrl = await listen(legacyServer);
  const adminKey = 'v13-admin-key';

  const gw = createZeroTrustGateway({
    dbPath: ':memory:',
    auditLogPath: null,
    adminApiKey: adminKey,
    services: {
      'k8s-prod': {
        id: 'k8s-prod',
        name: 'Production Kubernetes API',
        prefix: '/svc/k8s',
        target: legacyUrl,
        tier: 'kubernetes',
        requireJit: false,
        allowedRoles: ['admin', 'operator'],
      },
      'internal-portal': {
        id: 'internal-portal',
        name: 'Internal Portal',
        prefix: '/svc/portal',
        target: legacyUrl,
        tier: 'standard',
        requireJit: false,
        allowedRoles: ['admin', 'operator'],
      },
    },
  });

  const opKeys = SovereignIdentityAuthority.generateClientKeyPair();
  gw.ca.registerIdentity({ id: 'k8s-op', name: 'K8s Operator', role: 'operator', publicKeyPem: opKeys.publicKeyPem });

  const baseUrl = await listen(gw.server);

  const mockPg = net.createServer((sock) => {
    sock.on('error', () => {});
    sock.on('data', (d) => sock.write(`PG_OK:${d.toString('utf8')}`));
  });
  await new Promise((resolve) => mockPg.listen(0, '127.0.0.1', resolve));
  const pgPort = mockPg.address().port;

  t.after(() => {
    gw.tcpProxy.closeAll();
    gw.haBus.close();
    gw.server.close();
    gw.store.close();
    legacyServer.close();
    mockPg.close();
  });

  // 1. Threat Intel Malicious IP IoC blocked immediately before auth
  const badIpRes = await fetch(`${baseUrl}/svc/portal/health`, {
    headers: { 'X-Real-IP': '198.51.100.66' },
  });
  assert.equal(badIpRes.status, 403);
  assert.equal((await badIpRes.json()).error, 'THREAT_INTEL_IP_BLOCKED');

  // Dynamic Threat Intel Feed Sync (adds custom IP + CVE)
  const syncRes = await fetch(`${baseUrl}/api/threat-intel/sync`, {
    method: 'POST',
    headers: { 'X-Admin-Key': adminKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      source: 'national-cert-feed',
      maliciousIps: ['192.0.2.77'],
      kevPatterns: [{ cveId: 'CVE-2026-9999', regex: '/backdoor-probe', description: 'Zero-day probe' }],
    }),
  });
  assert.equal(syncRes.status, 200);
  const blockedSyncedIp = await fetch(`${baseUrl}/svc/portal/health`, { headers: { 'X-Real-IP': '192.0.2.77' } });
  assert.equal(blockedSyncedIp.status, 403);

  // Authenticate operator
  const ch = await (
    await fetch(`${baseUrl}/auth/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identityId: 'k8s-op' }),
    })
  ).json();
  const sig = crypto
    .sign(null, Buffer.from(ch.nonce, 'utf8'), crypto.createPrivateKey(opKeys.privateKeyPem))
    .toString('base64');
  const { token } = await (
    await fetch(`${baseUrl}/auth/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Device-Fingerprint': 'k8s-dev' },
      body: JSON.stringify({ identityId: 'k8s-op', nonce: ch.nonce, signatureBase64: sig }),
    })
  ).json();

  // 2. CISA KEV Signature Probe blocked (CVE-2024-3400 PAN-OS probe)
  const kevRes = await fetch(`${baseUrl}/svc/portal/ssl-vpn/hipreport.esp`, {
    headers: { Authorization: `Bearer ${token}`, 'X-Device-Fingerprint': 'k8s-dev' },
  });
  assert.equal(kevRes.status, 403);
  const kevBody = await kevRes.json();
  assert.equal(kevBody.error, 'THREAT_INTEL_KEV_BLOCKED');
  assert.equal(kevBody.cveId, 'CVE-2024-3400');

  // Reset risk score for K8s test
  gw.ca.unfreezeIdentity('k8s-op');
  gw.anomaly.resetRiskScore('k8s-op');

  // 3. Kubernetes API Guard blocks operator DELETE /api/v1/namespaces/production
  const k8sDelRes = await fetch(`${baseUrl}/svc/k8s/api/v1/namespaces/production`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${token}`, 'X-Device-Fingerprint': 'k8s-dev' },
  });
  assert.equal(k8sDelRes.status, 403);
  const k8sDelBody = await k8sDelRes.json();
  assert.equal(k8sDelBody.error, 'K8S_GUARD_BLOCKED');
  assert.equal(k8sDelBody.ruleId, 'K8S-GUARD-DEL-NS');

  // 4. TLS-Terminated SQL Guard inspects encrypted TLS PostgreSQL tunnel and blocks DROP TABLE
  const tlsTunRes = await fetch(`${baseUrl}/api/tcp/tunnel`, {
    method: 'POST',
    headers: { 'X-Admin-Key': adminKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      identityId: 'k8s-op',
      serviceId: 'pg-encrypted-db',
      protocol: 'postgres',
      targetHost: '127.0.0.1',
      targetPort: pgPort,
      useTls: true,
    }),
  });
  assert.equal(tlsTunRes.status, 201);
  const { tunnel } = await tlsTunRes.json();

  const tlsGuardOut = await new Promise((resolve, reject) => {
    const sock = tls.connect(
      { host: tunnel.localHost, port: tunnel.localPort, rejectUnauthorized: false },
      () => {
        sock.write('DROP TABLE citizens;\n');
      }
    );
    let out = '';
    sock.on('data', (d) => {
      out += d.toString('utf8');
      if (out.includes('SOVEREIGN_SQL_GUARD_BLOCKED')) resolve(out);
    });
    sock.on('error', reject);
  });
  assert.match(tlsGuardOut, /SQL-GUARD-DROP/);

  // 5. 24/7 Real-Time Webhook Alert Notifier
  const { RealTimeAlertNotifier } = await import('../src/security/notifier.js');
  let webhookReceived = null;
  const httpMod = await import('node:http');
  const webhookSrv = httpMod.default.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      webhookReceived = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      res.writeHead(200);
      res.end('ok');
    });
  });
  await new Promise((resolve) => webhookSrv.listen(0, '127.0.0.1', resolve));
  const whUrl = `http://127.0.0.1:${webhookSrv.address().port}/hook`;
  const notifier = new RealTimeAlertNotifier({ webhookUrl: whUrl });
  const notifRes = await notifier.notifyCritical({
    signalType: 'AUTO_KILL_SWITCH_TRIGGERED',
    identityId: 'k8s-op',
    riskScore: 95,
    autoContained: true,
  });
  webhookSrv.close();
  assert.equal(notifRes.sent, true);
  assert.match(webhookReceived.text, /AUTO_KILL_SWITCH_TRIGGERED/);
});

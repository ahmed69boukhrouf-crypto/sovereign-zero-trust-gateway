import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createZeroTrustGateway } from '../src/gateway/server.js';
import { createLegacyDemoServer } from '../src/legacy/demo-service.js';
import { SovereignIdentityAuthority } from '../src/crypto/ca.js';

async function startServer(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return `http://127.0.0.1:${port}`;
}

async function authenticate(baseUrl, { identityId, privateKeyPem, device = 'gov-laptop-01' }) {
  const chRes = await fetch(`${baseUrl}/auth/challenge`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ identityId }),
  });
  assert.equal(chRes.status, 200);
  const { nonce } = await chRes.json();

  const signatureBase64 = crypto
    .sign(null, Buffer.from(nonce, 'utf8'), crypto.createPrivateKey(privateKeyPem))
    .toString('base64');

  const verRes = await fetch(`${baseUrl}/auth/verify`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Device-Fingerprint': device,
    },
    body: JSON.stringify({ identityId, nonce, signatureBase64 }),
  });
  assert.equal(verRes.status, 200);
  return verRes.json();
}

test('Sovereign Zero-Trust Gateway — Phases 1 to 4 end-to-end verification', async (t) => {
  const legacyServer = createLegacyDemoServer();
  const legacyUrl = await startServer(legacyServer);

  const adminKey = 'test-sovereign-admin-key';
  const gateway = createZeroTrustGateway({
    auditLogPath: null, // In-memory audit chain for clean isolated tests
    adminApiKey: adminKey,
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
      'vendor-api': {
        id: 'vendor-api',
        name: 'Vendor API',
        prefix: '/svc/vendor',
        target: legacyUrl,
        tier: 'vendor-isolated',
        requireJit: true,
        allowedRoles: ['admin', 'vendor'],
      },
      'internal-portal': {
        id: 'internal-portal',
        name: 'Internal Portal',
        prefix: '/svc/portal',
        target: legacyUrl,
        tier: 'standard',
        requireJit: false,
        allowedRoles: ['admin', 'operator', 'auditor'],
      },
    },
  });

  const operatorKeys = SovereignIdentityAuthority.generateClientKeyPair();
  const vendorKeys = SovereignIdentityAuthority.generateClientKeyPair();
  const attackerKeys = SovereignIdentityAuthority.generateClientKeyPair();

  gateway.ca.registerIdentity({
    id: 'op-01',
    name: 'Border Operator',
    role: 'operator',
    publicKeyPem: operatorKeys.publicKeyPem,
  });
  gateway.ca.registerIdentity({
    id: 'vendor-01',
    name: 'Contractor API',
    role: 'vendor',
    vendorScope: 'vendor-api',
    publicKeyPem: vendorKeys.publicKeyPem,
  });
  gateway.ca.registerIdentity({
    id: 'op-compromised',
    name: 'Compromised Operator',
    role: 'operator',
    publicKeyPem: attackerKeys.publicKeyPem,
  });

  const baseUrl = await startServer(gateway.server);

  t.after(() => {
    gateway.server.close();
    legacyServer.close();
  });

  // ------------------------------------------------------------------
  // Phase 1: FIDO2/Ed25519 Auth, Proxying with Internal Assertion, & Session Binding
  // ------------------------------------------------------------------
  const opAuth = await authenticate(baseUrl, {
    identityId: 'op-01',
    privateKeyPem: operatorKeys.privateKeyPem,
    device: 'trusted-workstation-A',
  });
  assert.ok(opAuth.token);

  // Access standard portal succeeds and forwards signed internal assertion
  const portalRes = await fetch(`${baseUrl}/svc/portal/records`, {
    headers: {
      Authorization: `Bearer ${opAuth.token}`,
      'X-Device-Fingerprint': 'trusted-workstation-A',
    },
  });
  assert.equal(portalRes.status, 200);
  const portalBody = await portalRes.json();
  assert.equal(portalBody.verifiedByGateway, true);
  assert.equal(portalBody.ztIdentity, 'op-01');

  // ------------------------------------------------------------------
  // Phase 2: Default-Deny, JIT Access Workflow, Vendor Isolation, & Egress Control
  // ------------------------------------------------------------------
  // Critical border DB requires JIT -> denied before grant
  const deniedBeforeJit = await fetch(`${baseUrl}/svc/border/records`, {
    headers: {
      Authorization: `Bearer ${opAuth.token}`,
      'X-Device-Fingerprint': 'trusted-workstation-A',
    },
  });
  assert.equal(deniedBeforeJit.status, 403);
  assert.equal((await deniedBeforeJit.json()).error, 'JIT_GRANT_REQUIRED');

  // Request JIT and approve it
  const jitReqRes = await fetch(`${baseUrl}/api/jit/request`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${opAuth.token}`,
      'X-Device-Fingerprint': 'trusted-workstation-A',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ serviceId: 'legacy-border-db', durationMinutes: 10, justification: 'Audit check' }),
  });
  assert.equal(jitReqRes.status, 201);
  const { request: jitReq } = await jitReqRes.json();

  const jitApproveRes = await fetch(`${baseUrl}/api/jit/decide`, {
    method: 'POST',
    headers: { 'X-Admin-Key': adminKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({ requestId: jitReq.id, approve: true }),
  });
  assert.equal(jitApproveRes.status, 200);

  // Now border DB access succeeds
  const allowedAfterJit = await fetch(`${baseUrl}/svc/border/records`, {
    headers: {
      Authorization: `Bearer ${opAuth.token}`,
      'X-Device-Fingerprint': 'trusted-workstation-A',
    },
  });
  assert.equal(allowedAfterJit.status, 200);

  // Vendor isolation: vendor-01 cannot laterally move into legacy-border-db
  const vendorAuth = await authenticate(baseUrl, {
    identityId: 'vendor-01',
    privateKeyPem: vendorKeys.privateKeyPem,
    device: 'vendor-gateway-01',
  });
  const lateralMoveRes = await fetch(`${baseUrl}/svc/border/records`, {
    headers: {
      Authorization: `Bearer ${vendorAuth.token}`,
      'X-Device-Fingerprint': 'vendor-gateway-01',
    },
  });
  assert.equal(lateralMoveRes.status, 403);
  assert.equal((await lateralMoveRes.json()).error, 'ROLE_DENIED_BY_SEGMENTATION');

  // Egress allowlist check: internal host allowed, external attacker host blocked
  const egressOk = await fetch(`${baseUrl}/api/egress/check`, {
    method: 'POST',
    headers: { 'X-Admin-Key': adminKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({ targetHost: 'siem.internal.gov.local' }),
  });
  assert.equal(egressOk.status, 200);

  const egressBlocked = await fetch(`${baseUrl}/api/egress/check`, {
    method: 'POST',
    headers: { 'X-Admin-Key': adminKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({ targetHost: 'exfil.evil-c2.example' }),
  });
  assert.equal(egressBlocked.status, 403);

  // ------------------------------------------------------------------
  // Phase 3: Virtual Patching WAF + Auto Kill-Switch on Risk Threshold
  // ------------------------------------------------------------------
  const attackerAuth = await authenticate(baseUrl, {
    identityId: 'op-compromised',
    privateKeyPem: attackerKeys.privateKeyPem,
    device: 'device-X',
  });

  // 1st attack: SQL Injection -> Virtual Patch blocks & adds 45 risk points
  const sqliRes = await fetch(`${baseUrl}/svc/portal/search?q=1' UNION SELECT * FROM users--`, {
    headers: {
      Authorization: `Bearer ${attackerAuth.token}`,
      'X-Device-Fingerprint': 'device-X',
    },
  });
  assert.equal(sqliRes.status, 403);
  const sqliBody = await sqliRes.json();
  assert.equal(sqliBody.error, 'VIRTUAL_PATCH_BLOCKED');
  assert.equal(sqliBody.category, 'SQL_INJECTION');
  assert.equal(sqliBody.killSwitchTriggered, false);

  // 2nd attack: Path Traversal -> +45 risk points (total 90 >= 70) -> Auto Kill-Switch triggers!
  const traversalRes = await fetch(`${baseUrl}/svc/portal/files?path=../../etc/passwd`, {
    headers: {
      Authorization: `Bearer ${attackerAuth.token}`,
      'X-Device-Fingerprint': 'device-X',
    },
  });
  assert.equal(traversalRes.status, 403);
  const traversalBody = await traversalRes.json();
  assert.equal(traversalBody.killSwitchTriggered, true);

  // Subsequent benign request with the same token is immediately rejected (session revoked / identity frozen)
  const postKillRes = await fetch(`${baseUrl}/svc/portal/health`, {
    headers: {
      Authorization: `Bearer ${attackerAuth.token}`,
      'X-Device-Fingerprint': 'device-X',
    },
  });
  assert.equal(postKillRes.status, 401);
  assert.equal((await postKillRes.json()).error, 'SESSION_REVOKED');

  // Stolen session replay from another device triggers immediate SESSION_BINDING_MISMATCH + Auto Kill-Switch
  const replayRes = await fetch(`${baseUrl}/svc/portal/records`, {
    headers: {
      Authorization: `Bearer ${opAuth.token}`,
      'X-Device-Fingerprint': 'attacker-stolen-device-Z',
    },
  });
  assert.equal(replayRes.status, 401);
  assert.equal((await replayRes.json()).error, 'SESSION_BINDING_MISMATCH');

  // ------------------------------------------------------------------
  // Phase 4: Tamper-Evident Audit Chain, Admin Dashboard, & SIEM Export
  // ------------------------------------------------------------------
  const dashRes = await fetch(`${baseUrl}/dashboard`);
  assert.equal(dashRes.status, 200);
  const dashHtml = await dashRes.text();
  assert.match(dashHtml, /Sovereign Zero-Trust Control Plane/);

  const overviewRes = await fetch(`${baseUrl}/api/overview`, {
    headers: { 'X-Admin-Key': adminKey },
  });
  assert.equal(overviewRes.status, 200);
  const overview = await overviewRes.json();
  assert.equal(overview.auditIntegrity.valid, true);
  assert.ok(overview.alerts.some((a) => a.signalType === 'AUTO_KILL_SWITCH_TRIGGERED'));

  const syslogRes = await fetch(`${baseUrl}/api/siem/export?format=syslog`, {
    headers: { 'X-Admin-Key': adminKey },
  });
  assert.equal(syslogRes.status, 200);
  const syslogText = await syslogRes.text();
  assert.match(syslogText, /sovereign-zt-gateway control-plane/);
});

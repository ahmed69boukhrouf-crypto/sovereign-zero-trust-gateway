import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { createZeroTrustGateway } from '../src/gateway/server.js';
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

test('v1.5.0 Human-Factor & Insider-Threat Defenses: Four-Eyes Dual-Control, Inline DLP, Canary Honeytokens, Device Posture & Impossible Travel', async (t) => {
  // Backend returning accidental PII / secrets to test Inline DLP Masking
  const leakyBackend = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        customer: 'Citizen-01',
        card: '4532-1111-2222-4242',
        stripeSecret: 'sk_live_SuperSecretKey99887766',
      })
    );
  });
  const backendUrl = await listen(leakyBackend);
  const adminKey = 'v15-human-defense-key';

  const gw = createZeroTrustGateway({
    dbPath: ':memory:',
    auditLogPath: null,
    adminApiKey: adminKey,
    requireDualControlForCritical: true,
    enforceDevicePosture: true,
    enableDlp: true,
    services: {
      'legacy-border-db': {
        id: 'legacy-border-db',
        name: 'Critical Border DB',
        prefix: '/svc/border',
        target: backendUrl,
        tier: 'critical',
        requireJit: true,
        allowedRoles: ['admin', 'operator'],
      },
      'internal-portal': {
        id: 'internal-portal',
        name: 'Internal Portal',
        prefix: '/svc/portal',
        target: backendUrl,
        tier: 'standard',
        requireJit: false,
        allowedRoles: ['admin', 'operator'],
      },
    },
  });

  const opKeys = SovereignIdentityAuthority.generateClientKeyPair();
  const canaryKeys = SovereignIdentityAuthority.generateClientKeyPair();
  const travelKeys = SovereignIdentityAuthority.generateClientKeyPair();

  gw.ca.registerIdentity({ id: 'op-human', name: 'Operator', role: 'operator', publicKeyPem: opKeys.publicKeyPem });
  gw.ca.registerIdentity({ id: 'op-canary', name: 'Insider', role: 'operator', publicKeyPem: canaryKeys.publicKeyPem });
  gw.ca.registerIdentity({ id: 'op-travel', name: 'Traveler', role: 'operator', publicKeyPem: travelKeys.publicKeyPem });

  const baseUrl = await listen(gw.server);

  t.after(() => {
    gw.tcpProxy.closeAll();
    gw.haBus.close();
    gw.server.close();
    gw.store.close();
    leakyBackend.close();
  });

  const opAuth = await authClient(baseUrl, 'op-human', opKeys.privateKeyPem, 'laptop-1');
  const compliantHeaders = {
    Authorization: `Bearer ${opAuth.token}`,
    'X-Device-Fingerprint': 'laptop-1',
    'X-Device-Posture': 'diskEncrypted=true;osPatched=true',
    'X-Geo-Country': 'MA',
  };

  // 1. Device Posture Enforcement blocks unencrypted device
  const unencryptedRes = await fetch(`${baseUrl}/svc/portal/data`, {
    headers: {
      Authorization: `Bearer ${opAuth.token}`,
      'X-Device-Fingerprint': 'laptop-1',
      'X-Device-Posture': 'diskEncrypted=false;osPatched=true',
    },
  });
  assert.equal(unencryptedRes.status, 403);
  assert.equal((await unencryptedRes.json()).error, 'DEVICE_DISK_UNENCRYPTED');

  // 2. Inline DLP automatically masks Credit Card & API Secret in proxied response
  const dlpRes = await fetch(`${baseUrl}/svc/portal/data`, { headers: compliantHeaders });
  assert.equal(dlpRes.status, 200);
  assert.equal(dlpRes.headers.get('x-zt-dlp-redacted'), '2');
  const dlpBody = await dlpRes.json();
  assert.equal(dlpBody.card, '****-****-****-4242');
  assert.equal(dlpBody.stripeSecret, '[REDACTED_SECRET]');

  // 3. Zero-Friction Actionable Hint on JIT_GRANT_REQUIRED
  const jitDenied = await fetch(`${baseUrl}/svc/border/records`, { headers: compliantHeaders });
  assert.equal(jitDenied.status, 403);
  const jitDeniedBody = await jitDenied.json();
  assert.equal(jitDeniedBody.error, 'JIT_GRANT_REQUIRED');
  assert.match(jitDeniedBody.hint, /ztctl jit --service legacy-border-db/);

  // 4. Four-Eyes Dual-Control Approval & No Self-Approval
  const jitReq = await (
    await fetch(`${baseUrl}/api/jit/request`, {
      method: 'POST',
      headers: { ...compliantHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({ serviceId: 'legacy-border-db', durationMinutes: 10, justification: 'Audit' }),
    })
  ).json();

  // Self-approval forbidden
  const selfApprove = await fetch(`${baseUrl}/api/jit/decide`, {
    method: 'POST',
    headers: { 'X-Admin-Key': adminKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({ requestId: jitReq.request.id, approve: true, decidedBy: 'op-human' }),
  });
  assert.equal(selfApprove.status, 403);
  assert.equal((await selfApprove.json()).error, 'SELF_APPROVAL_FORBIDDEN');

  // First admin approves -> pending_second_approval
  const firstApp = await (
    await fetch(`${baseUrl}/api/jit/decide`, {
      method: 'POST',
      headers: { 'X-Admin-Key': adminKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ requestId: jitReq.request.id, approve: true, decidedBy: 'ciso-1' }),
    })
  ).json();
  assert.equal(firstApp.awaitingSecondApprover, true);
  assert.equal(firstApp.request.status, 'pending_second_approval');

  // Same admin cannot approve twice
  const sameAdmin = await fetch(`${baseUrl}/api/jit/decide`, {
    method: 'POST',
    headers: { 'X-Admin-Key': adminKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({ requestId: jitReq.request.id, approve: true, decidedBy: 'ciso-1' }),
  });
  assert.equal(sameAdmin.status, 403);
  assert.equal((await sameAdmin.json()).error, 'DUAL_CONTROL_REQUIRES_SECOND_ADMIN');

  // Second distinct admin approves -> active!
  const secondApp = await (
    await fetch(`${baseUrl}/api/jit/decide`, {
      method: 'POST',
      headers: { 'X-Admin-Key': adminKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ requestId: jitReq.request.id, approve: true, decidedBy: 'cto-2' }),
    })
  ).json();
  assert.equal(secondApp.request.status, 'approved');

  // 5. Canary Honeytoken Trap (/svc/portal/.env) triggers instant Auto Kill-Switch
  const canAuth = await authClient(baseUrl, 'op-canary', canaryKeys.privateKeyPem, 'insider-pc');
  const canRes = await fetch(`${baseUrl}/svc/portal/.env`, {
    headers: {
      Authorization: `Bearer ${canAuth.token}`,
      'X-Device-Fingerprint': 'insider-pc',
      'X-Device-Posture': 'diskEncrypted=true;osPatched=true',
    },
  });
  assert.equal(canRes.status, 403);
  const canBody = await canRes.json();
  assert.equal(canBody.error, 'CANARY_HONEYTOKEN_TRIGGERED');
  assert.equal(canBody.killSwitchTriggered, true);
  assert.equal(gw.ca.frozenIdentities.has('op-canary'), true);

  // 6. Impossible Travel (MA -> RU within milliseconds) triggers Auto Kill-Switch
  const trAuth = await authClient(baseUrl, 'op-travel', travelKeys.privateKeyPem, 'travel-pc');
  const maRes = await fetch(`${baseUrl}/svc/portal/data`, {
    headers: {
      Authorization: `Bearer ${trAuth.token}`,
      'X-Device-Fingerprint': 'travel-pc',
      'X-Device-Posture': 'diskEncrypted=true;osPatched=true',
      'X-Geo-Country': 'MA',
    },
  });
  assert.equal(maRes.status, 200);

  const ruRes = await fetch(`${baseUrl}/svc/portal/data`, {
    headers: {
      Authorization: `Bearer ${trAuth.token}`,
      'X-Device-Fingerprint': 'travel-pc',
      'X-Device-Posture': 'diskEncrypted=true;osPatched=true',
      'X-Geo-Country': 'RU',
    },
  });
  assert.equal(ruRes.status, 403);
  const ruBody = await ruRes.json();
  assert.equal(ruBody.error, 'IMPOSSIBLE_TRAVEL_DETECTED');
  assert.equal(ruBody.killSwitchTriggered, true);
});

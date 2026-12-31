import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import { createZeroTrustGateway } from '../src/gateway/server.js';
import { SovereignIdentityAuthority } from '../src/crypto/ca.js';
import { extractPostgresWireQueries } from '../src/proxy/tcp-proxy.js';

function buildPgQueryFrame(sql) {
  const body = Buffer.concat([Buffer.from(sql, 'utf8'), Buffer.from([0x00])]);
  const header = Buffer.alloc(5);
  header[0] = 0x51; // 'Q' Simple Query
  header.writeInt32BE(4 + body.length, 1);
  return Buffer.concat([header, body]);
}

function buildPgParseFrame(stmtName, sql) {
  const body = Buffer.concat([
    Buffer.from(stmtName, 'utf8'),
    Buffer.from([0x00]),
    Buffer.from(sql, 'utf8'),
    Buffer.from([0x00, 0x00, 0x00]), // 0 parameter types
  ]);
  const header = Buffer.alloc(5);
  header[0] = 0x50; // 'P' Extended Parse
  header.writeInt32BE(4 + body.length, 1);
  return Buffer.concat([header, body]);
}

function signDeviceAttestation(claims, privateKeyPem) {
  const payloadB64 = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const sigB64 = crypto
    .sign(null, Buffer.from(payloadB64, 'utf8'), crypto.createPrivateKey(privateKeyPem))
    .toString('base64url');
  return `${payloadB64}.${sigB64}`;
}

test('v2.0 Upgrades: Cryptographic Device Attestation (zt-agent), Unified Sealed HSM Key Rotation & PostgreSQL v3 Wire-Protocol Parser', async () => {
  // 1. Unit check: PostgreSQL v3 binary wire parser ('Q' Simple Query & 'P' Extended Parse)
  const qFrame = buildPgQueryFrame('SELECT id FROM citizens;');
  const pFrame = buildPgParseFrame('stmt_1', 'TRUNCATE citizens;');
  const combined = Buffer.concat([qFrame, pFrame]);
  const parsed = extractPostgresWireQueries(combined);
  assert.deepEqual(parsed.queries, ['SELECT id FROM citizens;', 'TRUNCATE citizens;']);
  assert.equal(parsed.remaining.length, 0);

  // Fragmented frame must buffer remaining bytes cleanly
  const splitFirst = extractPostgresWireQueries(pFrame.subarray(0, 10));
  assert.equal(splitFirst.queries.length, 0);
  assert.equal(splitFirst.remaining.length, 10);
  const splitSecond = extractPostgresWireQueries(Buffer.concat([splitFirst.remaining, pFrame.subarray(10)]));
  assert.deepEqual(splitSecond.queries, ['TRUNCATE citizens;']);

  // 2. Live Gateway E2E: Signed Attestation + Unified Sealed HSM Zero-Downtime Rotation + Fragmented PG Wire Guard
  const upstream = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, service: 'v20-protected' }));
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const upPort = upstream.address().port;

  const gw = createZeroTrustGateway({
    port: 0,
    dbPath: ':memory:',
    auditLogPath: null,
    caKeyPath: null,
    adminApiKey: 'v20-admin-key',
    requireSignedAttestation: true,
    services: {
      'v20-app': {
        id: 'v20-app',
        name: 'v20 App',
        prefix: '/svc/v20',
        target: `http://127.0.0.1:${upPort}`,
        tier: 'standard',
        requireJit: false,
        allowedRoles: ['admin'],
      },
    },
  });
  await new Promise((r) => gw.server.listen(0, '127.0.0.1', r));
  const { port } = gw.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const kp = SovereignIdentityAuthority.generateClientKeyPair();
    gw.ca.registerIdentity({
      id: 'v20-admin',
      name: 'v20 Admin',
      role: 'admin',
      publicKeyPem: kp.publicKeyPem,
    });

    // Helper to authenticate and get a session token
    async function login(device) {
      const ch = await (await fetch(`${baseUrl}/auth/challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ identityId: 'v20-admin' }),
      })).json();
      const sig = crypto.sign(null, Buffer.from(ch.nonce, 'utf8'), crypto.createPrivateKey(kp.privateKeyPem)).toString('base64');
      return (await fetch(`${baseUrl}/auth/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Device-Fingerprint': device },
        body: JSON.stringify({ identityId: 'v20-admin', nonce: ch.nonce, signatureBase64: sig }),
      })).json();
    }

    // 2a. Mint session T1 BEFORE HSM rotation
    const login1 = await login('dev-v20');
    assert.equal(login1.ok, true);
    const t1Payload = JSON.parse(Buffer.from(login1.token.split('.')[0], 'base64url').toString('utf8'));
    assert.ok(t1Payload.kid && t1Payload.kid.startsWith('hsm_'), 'Session token must carry active HSM keyId');

    // Unsigned spoofed X-Device-Posture must be rejected when requireSignedAttestation is true
    const unsignedRes = await fetch(`${baseUrl}/svc/v20/ping`, {
      headers: {
        Authorization: `Bearer ${login1.token}`,
        'X-Device-Fingerprint': 'dev-v20',
        'X-Device-Posture': 'diskEncrypted=true;osPatched=true',
      },
    });
    assert.equal(unsignedRes.status, 403);
    assert.equal((await unsignedRes.json()).error, 'DEVICE_ATTESTATION_REQUIRED');

    // Valid Ed25519-signed X-Device-Attestation succeeds
    const now = Date.now();
    const validAttest = signDeviceAttestation(
      { hostname: 'corp-01', diskEncrypted: true, osPatched: true, iat: now, exp: now + 300_000 },
      kp.privateKeyPem
    );
    const okBeforeRotate = await fetch(`${baseUrl}/svc/v20/ping`, {
      headers: {
        Authorization: `Bearer ${login1.token}`,
        'X-Device-Fingerprint': 'dev-v20',
        'X-Device-Attestation': validAttest,
      },
    });
    assert.equal(okBeforeRotate.status, 200);

    // 2b. Rotate Sealed HSM key live -> mint T2 -> verify BOTH T1 (retired key) and T2 (new key) work with zero downtime!
    const rotRes = await fetch(`${baseUrl}/api/hsm/rotate`, {
      method: 'POST',
      headers: { 'X-Admin-Key': 'v20-admin-key' },
    });
    assert.equal(rotRes.status, 200);
    const rotData = await rotRes.json();
    assert.notEqual(rotData.hsm.activeKeyId, t1Payload.kid, 'HSM keyId must change on rotation');

    const login2 = await login('dev-v20');
    const t2Payload = JSON.parse(Buffer.from(login2.token.split('.')[0], 'base64url').toString('utf8'));
    assert.equal(t2Payload.kid, rotData.hsm.activeKeyId, 'New session must be signed by rotated HSM key');

    const t1AfterRotate = await fetch(`${baseUrl}/svc/v20/ping`, {
      headers: {
        Authorization: `Bearer ${login1.token}`,
        'X-Device-Fingerprint': 'dev-v20',
        'X-Device-Attestation': validAttest,
      },
    });
    assert.equal(t1AfterRotate.status, 200, 'Pre-rotation session T1 must remain valid during grace period');

    const t2AfterRotate = await fetch(`${baseUrl}/svc/v20/ping`, {
      headers: {
        Authorization: `Bearer ${login2.token}`,
        'X-Device-Fingerprint': 'dev-v20',
        'X-Device-Attestation': validAttest,
      },
    });
    assert.equal(t2AfterRotate.status, 200, 'Post-rotation session T2 must succeed');

    // 2c. Fragmented binary PostgreSQL v3 'P' (Extended Parse) destructive frame blocked mid-stream
    const pgBackend = net.createServer((s) => s.on('data', () => s.write('OK\n')));
    await new Promise((r) => pgBackend.listen(0, '127.0.0.1', r));
    const tun = await gw.tcpProxy.openTunnel({
      identityId: 'v20-admin',
      sessionId: login2.session.sessionId,
      serviceId: 'pg-wire',
      protocol: 'postgres',
      targetHost: '127.0.0.1',
      targetPort: pgBackend.address().port,
    });
    const blockedReply = await new Promise((resolve) => {
      const cli = net.createConnection({ host: '127.0.0.1', port: tun.localPort }, () => {
        cli.write(pFrame.subarray(0, 12));
        setTimeout(() => cli.write(pFrame.subarray(12)), 25);
      });
      let out = '';
      cli.on('data', (d) => { out += d.toString('utf8'); });
      cli.on('close', () => resolve(out));
    });
    assert.match(blockedReply, /SOVEREIGN_SQL_GUARD_BLOCKED \(SQL-GUARD-TRUNCATE\)/);
    pgBackend.close();
  } finally {
    gw.tcpProxy.closeAll();
    gw.haBus.close();
    await new Promise((r) => gw.server.close(r));
    await new Promise((r) => upstream.close(r));
    if (gw.store) gw.store.close();
  }
});

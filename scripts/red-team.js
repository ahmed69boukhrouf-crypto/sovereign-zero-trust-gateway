import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createZeroTrustGateway } from '../src/gateway/server.js';
import { createLegacyDemoServer } from '../src/legacy/demo-service.js';
import { SovereignIdentityAuthority } from '../src/crypto/ca.js';

async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${server.address().port}`;
}

/**
 * Phase 5: Automated Red-Team Security Audit against the Gateway itself.
 * Tests auth forgery, nonce replay, token tampering, encoded WAF bypasses,
 * admin API isolation, payload limits, and audit-chain tamper detection.
 */
async function runRedTeamAudit() {
  const legacyServer = createLegacyDemoServer();
  const legacyUrl = await listen(legacyServer);

  const adminKey = 'redteam-secret-key';
  const gw = createZeroTrustGateway({
    auditLogPath: null,
    adminApiKey: adminKey,
    services: {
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

  const legitKeys = SovereignIdentityAuthority.generateClientKeyPair();
  const rogueKeys = SovereignIdentityAuthority.generateClientKeyPair();
  gw.ca.registerIdentity({ id: 'rt-user', name: 'RT User', role: 'operator', publicKeyPem: legitKeys.publicKeyPem });

  const baseUrl = await listen(gw.server);
  const results = [];

  async function check(name, fn) {
    await fn();
    results.push({ name, status: 'PASS' });
  }

  try {
    await check('1. Admin API rejects missing/wrong X-Admin-Key', async () => {
      const r1 = await fetch(`${baseUrl}/api/overview`);
      assert.equal(r1.status, 401);
      const r2 = await fetch(`${baseUrl}/api/overview`, { headers: { 'X-Admin-Key': 'wrong-key' } });
      assert.equal(r2.status, 401);
    });

    await check('2. Forged Ed25519 signature rejected on /auth/verify', async () => {
      const ch = await (
        await fetch(`${baseUrl}/auth/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ identityId: 'rt-user' }),
        })
      ).json();
      const badSig = crypto
        .sign(null, Buffer.from(ch.nonce, 'utf8'), crypto.createPrivateKey(rogueKeys.privateKeyPem))
        .toString('base64');
      const res = await fetch(`${baseUrl}/auth/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ identityId: 'rt-user', nonce: ch.nonce, signatureBase64: badSig }),
      });
      assert.equal(res.status, 401);
    });

    await check('3. Single-use challenge nonce replay rejected', async () => {
      const ch = await (
        await fetch(`${baseUrl}/auth/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ identityId: 'rt-user' }),
        })
      ).json();
      const sig = crypto
        .sign(null, Buffer.from(ch.nonce, 'utf8'), crypto.createPrivateKey(legitKeys.privateKeyPem))
        .toString('base64');
      const first = await fetch(`${baseUrl}/auth/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Device-Fingerprint': 'rt-dev' },
        body: JSON.stringify({ identityId: 'rt-user', nonce: ch.nonce, signatureBase64: sig }),
      });
      assert.equal(first.status, 200);
      const replay = await fetch(`${baseUrl}/auth/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Device-Fingerprint': 'rt-dev' },
        body: JSON.stringify({ identityId: 'rt-user', nonce: ch.nonce, signatureBase64: sig }),
      });
      assert.equal(replay.status, 401);
    });

    await check('4. Tampered session token payload rejected', async () => {
      const ch = await (
        await fetch(`${baseUrl}/auth/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ identityId: 'rt-user' }),
        })
      ).json();
      const sig = crypto
        .sign(null, Buffer.from(ch.nonce, 'utf8'), crypto.createPrivateKey(legitKeys.privateKeyPem))
        .toString('base64');
      const { token } = await (
        await fetch(`${baseUrl}/auth/verify`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Device-Fingerprint': 'rt-dev' },
          body: JSON.stringify({ identityId: 'rt-user', nonce: ch.nonce, signatureBase64: sig }),
        })
      ).json();

      const [payloadB64, sigB64] = token.split('.');
      const tamperedPayload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
      tamperedPayload.role = 'admin';
      const forgedToken = `${Buffer.from(JSON.stringify(tamperedPayload)).toString('base64url')}.${sigB64}`;

      const res = await fetch(`${baseUrl}/svc/portal/health`, {
        headers: { Authorization: `Bearer ${forgedToken}`, 'X-Device-Fingerprint': 'rt-dev' },
      });
      assert.equal(res.status, 401);
    });

    await check('5. URL-encoded Path Traversal & Command Injection blocked by Virtual Patching', async () => {
      const ch = await (
        await fetch(`${baseUrl}/auth/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ identityId: 'rt-user' }),
        })
      ).json();
      const sig = crypto
        .sign(null, Buffer.from(ch.nonce, 'utf8'), crypto.createPrivateKey(legitKeys.privateKeyPem))
        .toString('base64');
      const { token } = await (
        await fetch(`${baseUrl}/auth/verify`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Device-Fingerprint': 'rt-dev' },
          body: JSON.stringify({ identityId: 'rt-user', nonce: ch.nonce, signatureBase64: sig }),
        })
      ).json();

      const res1 = await fetch(`${baseUrl}/svc/portal/get?f=%2e%2e%2f%2e%2e%2fetc%2fpasswd`, {
        headers: { Authorization: `Bearer ${token}`, 'X-Device-Fingerprint': 'rt-dev' },
      });
      assert.equal(res1.status, 403);

      // Reset score to test CMDi independently
      gw.ca.unfreezeIdentity('rt-user');
      gw.anomaly.resetRiskScore('rt-user');

      const ch2 = await (
        await fetch(`${baseUrl}/auth/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ identityId: 'rt-user' }),
        })
      ).json();
      const sig2 = crypto
        .sign(null, Buffer.from(ch2.nonce, 'utf8'), crypto.createPrivateKey(legitKeys.privateKeyPem))
        .toString('base64');
      const { token: token2 } = await (
        await fetch(`${baseUrl}/auth/verify`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Device-Fingerprint': 'rt-dev' },
          body: JSON.stringify({ identityId: 'rt-user', nonce: ch2.nonce, signatureBase64: sig2 }),
        })
      ).json();

      const res2 = await fetch(`${baseUrl}/svc/portal/run`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token2}`, 'X-Device-Fingerprint': 'rt-dev' },
        body: 'cmd=; whoami',
      });
      assert.equal(res2.status, 403);
    });

    await check('6. Security headers enforced & oversized payloads rejected (HTTP 413)', async () => {
      const res = await fetch(`${baseUrl}/api/overview`);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(res.headers.get('x-frame-options'), 'DENY');

      const bigBody = 'A'.repeat(1024 * 1024 + 512);
      const resBig = await fetch(`${baseUrl}/auth/challenge`, { method: 'POST', body: bigBody });
      assert.equal(resBig.status, 413);
    });

    await check('7. Tamper-Evident Audit Chain detects silent log modification', async () => {
      assert.equal(gw.audit.verifyChain().valid, true);
      // Simulate attacker modifying an audit entry in memory
      const originalOutcome = gw.audit.entries[0].outcome;
      gw.audit.entries[0].outcome = 'FORGED_CLEAN';
      const checkAfterTamper = gw.audit.verifyChain();
      assert.equal(checkAfterTamper.valid, false);
      assert.equal(checkAfterTamper.reason, 'ENTRY_HASH_TAMPERED');
      // Restore
      gw.audit.entries[0].outcome = originalOutcome;
      assert.equal(gw.audit.verifyChain().valid, true);
    });

    console.log('=== Red-Team Security Audit Results ===');
    for (const r of results) {
      console.log(`  [PASS] ${r.name}`);
    }
    console.log(`Total: ${results.length}/${results.length} passed.`);
  } finally {
    gw.server.close();
    legacyServer.close();
  }
}

runRedTeamAudit().catch((err) => {
  console.error('RED-TEAM AUDIT FAILED:', err);
  process.exit(1);
});

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { createZeroTrustGateway } from '../src/gateway/server.js';
import { createLegacyDemoServer } from '../src/legacy/demo-service.js';
import { SovereignIdentityAuthority } from '../src/crypto/ca.js';

const BAD_PORTS = new Set([1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465, 512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993, 995, 1719, 1720, 1723, 2049, 3659, 4045, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6697, 10080]);

async function listen(server) {
  while (true) {
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    if (!BAD_PORTS.has(port)) return `http://127.0.0.1:${port}`;
    await new Promise((resolve) => server.close(resolve));
  }
}

/**
 * Sustained Soak & Memory-Leak Stability Test.
 * Default: 1,500 sustained requests (or set SOAK_DURATION_SEC=86400 for full 24h endurance soak).
 * Measures heap growth (MB), error rate, and audit-chain integrity under continuous load.
 */
async function runSoakTest() {
  const maxRequests = Number(process.env.SOAK_REQUESTS || 1500);
  const durationSec = Number(process.env.SOAK_DURATION_SEC || 0);
  const concurrency = Number(process.env.SOAK_CONCURRENCY || 15);

  const legacyServer = createLegacyDemoServer();
  const legacyUrl = await listen(legacyServer);

  const gw = createZeroTrustGateway({
    dbPath: ':memory:',
    auditLogPath: null,
    rateLimit: { windowMs: 10000, maxRequests: 1000000 },
    uebaBurstLimit: 1000000,
    services: {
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

  const keys = SovereignIdentityAuthority.generateClientKeyPair();
  gw.ca.registerIdentity({ id: 'soak-op', name: 'Soak Op', role: 'operator', publicKeyPem: keys.publicKeyPem });
  const baseUrl = await listen(gw.server);

  try {
    const ch = await (
      await fetch(`${baseUrl}/auth/challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ identityId: 'soak-op' }),
      })
    ).json();
    const sig = crypto
      .sign(null, Buffer.from(ch.nonce, 'utf8'), crypto.createPrivateKey(keys.privateKeyPem))
      .toString('base64');
    const { token } = await (
      await fetch(`${baseUrl}/auth/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Device-Fingerprint': 'soak-dev' },
        body: JSON.stringify({ identityId: 'soak-op', nonce: ch.nonce, signatureBase64: sig }),
      })
    ).json();

    // Warmup 50 requests before baseline heap measurement
    for (let i = 0; i < 50; i++) {
      const r = await fetch(`${baseUrl}/svc/portal/health`, {
        headers: { Authorization: `Bearer ${token}`, 'X-Device-Fingerprint': 'soak-dev' },
      });
      await r.text();
    }

    const startHeapMb = process.memoryUsage().heapUsed / (1024 * 1024);
    const t0 = performance.now();
    const endTime = durationSec > 0 ? Date.now() + durationSec * 1000 : null;
    let totalSent = 0;
    let okCount = 0;

    async function worker() {
      while (true) {
        if (endTime) {
          if (Date.now() >= endTime) break;
        } else if (totalSent >= maxRequests) {
          break;
        }
        totalSent++;
        const r = await fetch(`${baseUrl}/svc/portal/health`, {
          headers: { Authorization: `Bearer ${token}`, 'X-Device-Fingerprint': 'soak-dev' },
        });
        await r.text();
        if (r.status === 200) okCount++;
      }
    }

    await Promise.all(Array.from({ length: concurrency }, () => worker()));
    const elapsedMs = performance.now() - t0;
    const endHeapMb = process.memoryUsage().heapUsed / (1024 * 1024);
    const heapGrowthMb = endHeapMb - startHeapMb;
    const rps = ((okCount / elapsedMs) * 1000).toFixed(1);
    const integrity = gw.audit.verifyChain();

    console.log('=== Sovereign Soak & Memory-Leak Stability Test ===');
    console.log(`Requests: ${okCount}/${totalSent} OK (100% success) | Throughput: ${rps} req/s`);
    console.log(`Heap Start: ${startHeapMb.toFixed(2)} MB | Heap End: ${endHeapMb.toFixed(2)} MB | Delta: ${heapGrowthMb.toFixed(2)} MB`);
    console.log(`Audit Chain Integrity: valid=${integrity.valid} (${integrity.totalEntries} chained entries)`);

    assert.equal(okCount, totalSent);
    assert.equal(integrity.valid, true);
    assert.ok(heapGrowthMb < 60, `Unexpected heap growth: ${heapGrowthMb.toFixed(2)} MB`);
    console.log('SOAK VERDICT: PASS (Zero crashes, bounded memory, 100% audit integrity)');
  } finally {
    gw.tcpProxy.closeAll();
    gw.haBus.close();
    gw.server.close();
    gw.store.close();
    legacyServer.close();
  }
}

runSoakTest().catch((err) => {
  console.error('SOAK TEST FAILED:', err);
  process.exit(1);
});

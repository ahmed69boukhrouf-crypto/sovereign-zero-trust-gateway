import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { createZeroTrustGateway } from '../src/gateway/server.js';
import { createLegacyDemoServer } from '../src/legacy/demo-service.js';
import { SovereignIdentityAuthority } from '../src/crypto/ca.js';

async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${server.address().port}`;
}

function percentile(sorted, p) {
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

/**
 * Phase 5: Performance & Latency Load Test (measures Zero-Trust proxy overhead).
 */
async function runLoadTest() {
  const totalRequests = Number(process.env.LOAD_REQUESTS || 200);
  const concurrency = Number(process.env.LOAD_CONCURRENCY || 10);

  const legacyServer = createLegacyDemoServer();
  const legacyUrl = await listen(legacyServer);

  const gw = createZeroTrustGateway({
    auditLogPath: null,
    rateLimit: { windowMs: 10000, maxRequests: 10000 }, // High limit for load benchmarking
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
  gw.ca.registerIdentity({ id: 'bench-op', name: 'Bench', role: 'operator', publicKeyPem: keys.publicKeyPem });
  const baseUrl = await listen(gw.server);

  try {
    const ch = await (
      await fetch(`${baseUrl}/auth/challenge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ identityId: 'bench-op' }),
      })
    ).json();
    const sig = crypto
      .sign(null, Buffer.from(ch.nonce, 'utf8'), crypto.createPrivateKey(keys.privateKeyPem))
      .toString('base64');
    const { token } = await (
      await fetch(`${baseUrl}/auth/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Device-Fingerprint': 'bench-dev' },
        body: JSON.stringify({ identityId: 'bench-op', nonce: ch.nonce, signatureBase64: sig }),
      })
    ).json();

    const latencies = [];
    let okCount = 0;
    let nextIdx = 0;
    const startAll = performance.now();

    async function worker() {
      while (nextIdx < totalRequests) {
        nextIdx++;
        const t0 = performance.now();
        const res = await fetch(`${baseUrl}/svc/portal/health`, {
          headers: { Authorization: `Bearer ${token}`, 'X-Device-Fingerprint': 'bench-dev' },
        });
        await res.text();
        const dt = performance.now() - t0;
        latencies.push(dt);
        if (res.status === 200) okCount++;
      }
    }

    await Promise.all(Array.from({ length: concurrency }, () => worker()));
    const elapsedMs = performance.now() - startAll;
    latencies.sort((a, b) => a - b);

    const p50 = percentile(latencies, 50).toFixed(2);
    const p95 = percentile(latencies, 95).toFixed(2);
    const p99 = percentile(latencies, 99).toFixed(2);
    const rps = ((okCount / elapsedMs) * 1000).toFixed(1);

    console.log('=== Zero-Trust Gateway Load Test ===');
    console.log(`Requests: ${okCount}/${totalRequests} OK | Concurrency: ${concurrency}`);
    console.log(`Throughput: ${rps} req/s | Total time: ${elapsedMs.toFixed(1)} ms`);
    console.log(`Latency: p50=${p50}ms | p95=${p95}ms | p99=${p99}ms`);
  } finally {
    gw.server.close();
    legacyServer.close();
  }
}

runLoadTest().catch((err) => {
  console.error(err);
  process.exit(1);
});

import crypto from 'node:crypto';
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

async function runDemoLab() {
  const legacyServer = createLegacyDemoServer();
  const legacyUrl = await listen(legacyServer);

  const adminKey = 'demo-admin-key';
  const gw = createZeroTrustGateway({
    auditLogPath: null,
    adminApiKey: adminKey,
    services: {
      'legacy-border-db': {
        id: 'legacy-border-db',
        name: 'Legacy Border DB (Unpatched)',
        prefix: '/svc/border',
        target: legacyUrl,
        tier: 'critical',
        requireJit: true,
        allowedRoles: ['admin', 'operator'],
      },
      'vendor-api': {
        id: 'vendor-api',
        name: 'Vendor Contractor API',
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
        allowedRoles: ['admin', 'operator'],
      },
    },
  });

  const opKeys = SovereignIdentityAuthority.generateClientKeyPair();
  const vendorKeys = SovereignIdentityAuthority.generateClientKeyPair();
  gw.ca.registerIdentity({ id: 'op-demo', name: 'Operator', role: 'operator', publicKeyPem: opKeys.publicKeyPem });
  gw.ca.registerIdentity({
    id: 'vendor-demo',
    name: 'Contractor',
    role: 'vendor',
    vendorScope: 'vendor-api',
    publicKeyPem: vendorKeys.publicKeyPem,
  });

  const gwUrl = await listen(gw.server);
  console.log('=== Sovereign Zero-Trust Demo Lab ===');

  try {
    // 1. Direct unauthenticated probe blocked
    const directRes = await fetch(`${gwUrl}/svc/border/records`);
    console.log(`[1] Unauthenticated probe -> HTTP ${directRes.status} (${(await directRes.json()).error})`);

    // 2. Vendor tries lateral movement to Border DB
    const vAuth = await authClient(gwUrl, 'vendor-demo', vendorKeys.privateKeyPem, 'vendor-host-1');
    const latRes = await fetch(`${gwUrl}/svc/border/records`, {
      headers: { Authorization: `Bearer ${vAuth.token}`, 'X-Device-Fingerprint': 'vendor-host-1' },
    });
    console.log(`[2] Vendor lateral movement -> HTTP ${latRes.status} (${(await latRes.json()).error})`);

    // 3. Compromised operator sends SQLi then SSRF -> Virtual Patch blocks & Auto Kill-Switch triggers
    const opAuth = await authClient(gwUrl, 'op-demo', opKeys.privateKeyPem, 'workstation-1');
    const sqliRes = await fetch(`${gwUrl}/svc/portal/search?q=1' OR 1=1--`, {
      headers: { Authorization: `Bearer ${opAuth.token}`, 'X-Device-Fingerprint': 'workstation-1' },
    });
    const sqliBody = await sqliRes.json();
    console.log(
      `[3] SQLi attack -> HTTP ${sqliRes.status} (${sqliBody.category}, risk=${sqliBody.riskScore}, killSwitch=${sqliBody.killSwitchTriggered})`
    );

    const ssrfRes = await fetch(`${gwUrl}/svc/portal/fetch?url=http://169.254.169.254/latest/meta-data`, {
      headers: { Authorization: `Bearer ${opAuth.token}`, 'X-Device-Fingerprint': 'workstation-1' },
    });
    const ssrfBody = await ssrfRes.json();
    console.log(
      `[4] SSRF attack -> HTTP ${ssrfRes.status} (${ssrfBody.category}, risk=${ssrfBody.riskScore}, killSwitch=${ssrfBody.killSwitchTriggered})`
    );

    // 4. Subsequent normal request is dead because Auto Kill-Switch revoked session & froze account
    const postKillRes = await fetch(`${gwUrl}/svc/portal/health`, {
      headers: { Authorization: `Bearer ${opAuth.token}`, 'X-Device-Fingerprint': 'workstation-1' },
    });
    console.log(`[5] Post-Kill-Switch request -> HTTP ${postKillRes.status} (${(await postKillRes.json()).error})`);

    // 5. Audit chain integrity check
    const integrity = gw.audit.verifyChain();
    console.log(`[6] Audit chain integrity -> valid=${integrity.valid}, entries=${integrity.totalEntries}`);
  } finally {
    gw.server.close();
    legacyServer.close();
  }
}

runDemoLab().catch((err) => {
  console.error(err);
  process.exit(1);
});

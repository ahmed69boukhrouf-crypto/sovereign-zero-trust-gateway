import { DEFAULT_CONFIG } from './config.js';
import { createZeroTrustGateway } from './gateway/server.js';
import { createLegacyDemoServer } from './legacy/demo-service.js';
import { SovereignIdentityAuthority } from './crypto/ca.js';

const useTls = process.env.ZT_TLS === '1' || process.env.ZT_TLS === 'true';
const legacyServer = createLegacyDemoServer();
const gateway = createZeroTrustGateway({
  ...DEFAULT_CONFIG,
  dbPath: process.env.ZT_DB_PATH || 'data/sovereign.db',
  caKeyPath: process.env.ZT_CA_KEY_PATH || 'data/ca-key.enc.json',
  tls: useTls,
});

// Pre-enroll sample hardware-bound identities if not already stored in SQLite
if (!gateway.ca.identities.has('admin-01')) {
  const adminKeys = SovereignIdentityAuthority.generateClientKeyPair();
  gateway.ca.registerIdentity({
    id: 'admin-01',
    name: 'Sovereign Security Officer',
    role: 'admin',
    publicKeyPem: adminKeys.publicKeyPem,
  });
}
if (!gateway.ca.identities.has('vendor-01')) {
  const vendorKeys = SovereignIdentityAuthority.generateClientKeyPair();
  gateway.ca.registerIdentity({
    id: 'vendor-01',
    name: 'External Passport Contractor',
    role: 'vendor',
    vendorScope: 'vendor-api',
    publicKeyPem: vendorKeys.publicKeyPem,
  });
}

legacyServer.listen(DEFAULT_CONFIG.legacyPort, '127.0.0.1', () => {
  console.log(`[Hidden Legacy Backend] Listening strictly on 127.0.0.1:${DEFAULT_CONFIG.legacyPort}`);
});

gateway.server.listen(DEFAULT_CONFIG.gatewayPort, DEFAULT_CONFIG.gatewayHost, () => {
  const proto = useTls ? 'https' : 'http';
  console.log(
    `[Sovereign Zero-Trust Gateway] Listening on ${proto}://${DEFAULT_CONFIG.gatewayHost}:${DEFAULT_CONFIG.gatewayPort}`
  );
  console.log(`[Admin Dashboard] ${proto}://${DEFAULT_CONFIG.gatewayHost}:${DEFAULT_CONFIG.gatewayPort}/dashboard`);
});

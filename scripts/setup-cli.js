import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadOrCreateTlsCert } from '../src/crypto/tls.js';
import { SovereignStore } from '../src/storage/db.js';
import { SovereignIdentityAuthority } from '../src/crypto/ca.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

/**
 * Sovereign Setup CLI (Zero Dependencies):
 * Initializes SQLite database, generates TLS X.509 certificate, generates strong Admin & OIDC secrets,
 * enrolls initial hardware-bound Admin keypair, and writes .env.sovereign.
 */
function runSetup() {
  const dataDir = path.join(ROOT, 'data');
  const certDir = path.join(dataDir, 'certs');
  const dbPath = path.join(dataDir, 'sovereign.db');
  const envPath = path.join(ROOT, '.env.sovereign');

  fs.mkdirSync(dataDir, { recursive: true });

  // 1. Generate TLS 1.3 X.509 self-signed certificate
  const tls = loadOrCreateTlsCert(certDir, 'localhost');

  // 2. Initialize persistent SQLite database & enroll admin-01 keypair
  const store = new SovereignStore(dbPath);
  const existing = store.loadIdentities();
  let adminKeyPath = null;
  if (!existing.some((i) => i.id === 'admin-01')) {
    const kp = SovereignIdentityAuthority.generateClientKeyPair();
    store.saveIdentity({
      id: 'admin-01',
      name: 'Sovereign Security Officer',
      role: 'admin',
      vendorScope: null,
      publicKeyPem: kp.publicKeyPem,
      registeredAt: new Date().toISOString(),
    });
    adminKeyPath = path.join(dataDir, 'admin-01.private.pem');
    fs.writeFileSync(adminKeyPath, kp.privateKeyPem, 'utf8');
  }
  store.close();

  // 3. Write .env.sovereign with strong random secrets (if not already present)
  let envCreated = false;
  if (!fs.existsSync(envPath)) {
    const adminSecret = crypto.randomBytes(24).toString('hex');
    const oidcSecret = crypto.randomBytes(24).toString('hex');
    fs.writeFileSync(
      envPath,
      `ZT_HOST=127.0.0.1
ZT_PORT=8443
ZT_TLS=true
ZT_DB_PATH=data/sovereign.db
ZT_AUDIT_LOG=data/audit.jsonl
ZT_ADMIN_KEY=${adminSecret}
ZT_OIDC_ISSUER=https://sso.internal.gov.local
ZT_OIDC_AUDIENCE=sovereign-zt-gateway
ZT_OIDC_SECRET=${oidcSecret}
`,
      'utf8'
    );
    envCreated = true;
  }

  console.log('=== Sovereign Zero-Trust Setup CLI Complete ===');
  console.log(`  SQLite DB:   ${dbPath}`);
  console.log(`  TLS Cert:    ${tls.certPath} (${tls.generated ? 'newly generated' : 'existing'})`);
  console.log(`  Env Config:  ${envPath} (${envCreated ? 'newly generated' : 'existing'})`);
  if (adminKeyPath) {
    console.log(`  Admin Key:   ${adminKeyPath} (keep offline & protected!)`);
  }
}

runSetup();

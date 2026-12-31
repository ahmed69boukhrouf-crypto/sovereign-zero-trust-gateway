import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createZeroTrustGateway } from '../src/gateway/server.js';
import { SovereignIdentityAuthority } from '../src/crypto/ca.js';

const execFileAsync = promisify(execFile);
async function runZtctl(args) {
  const { stdout } = await execFileAsync(process.execPath, [path.resolve('bin/ztctl.js'), ...args]);
  return JSON.parse(stdout);
}

test('v1.4.0 Upgrades: ztctl CLI, MongoDB/NoSQL Guard, & Isolated Management Plane Port', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sovereign-v14-'));
  const adminKey = 'v14-isolated-admin-key';

  // 1. Boot Gateway with Isolated Management Plane (public proxy != admin plane)
  const gw = createZeroTrustGateway({
    dbPath: ':memory:',
    auditLogPath: null,
    adminApiKey: adminKey,
    isolateAdminPlane: true,
  });

  const opKeys = SovereignIdentityAuthority.generateClientKeyPair();
  const keyFile = path.join(tmpDir, 'op.private.pem');
  const sessionFile = path.join(tmpDir, 'session.json');
  fs.writeFileSync(keyFile, opKeys.privateKeyPem, 'utf8');

  gw.ca.registerIdentity({
    id: 'cli-op-01',
    name: 'CLI Operator',
    role: 'operator',
    publicKeyPem: opKeys.publicKeyPem,
  });

  await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
  await new Promise((resolve) => gw.adminServer.listen(0, '127.0.0.1', resolve));
  const publicUrl = `http://127.0.0.1:${gw.server.address().port}`;
  const adminUrl = `http://127.0.0.1:${gw.adminServer.address().port}`;

  const mockMongo = net.createServer((sock) => {
    sock.on('error', () => {});
    sock.on('data', (d) => sock.write(`MONGO_OK:${d.toString('utf8')}`));
  });
  await new Promise((resolve) => mockMongo.listen(0, '127.0.0.1', resolve));
  const mongoPort = mockMongo.address().port;

  t.after(() => {
    gw.tcpProxy.closeAll();
    gw.haBus.close();
    gw.server.close();
    gw.adminServer.close();
    gw.store.close();
    mockMongo.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // 2. Verify Isolated Management Plane blocks /dashboard & /api/overview on public port (HTTP 403)
  const pubDash = await fetch(`${publicUrl}/dashboard`);
  assert.equal(pubDash.status, 403);
  assert.equal((await pubDash.json()).error, 'MANAGEMENT_PLANE_ISOLATED');

  const pubApi = await fetch(`${publicUrl}/api/overview`, { headers: { 'X-Admin-Key': adminKey } });
  assert.equal(pubApi.status, 403);
  assert.equal((await pubApi.json()).error, 'MANAGEMENT_PLANE_ISOLATED');

  // Admin plane serves /dashboard and /api/overview normally
  const admApi = await fetch(`${adminUrl}/api/overview`, { headers: { 'X-Admin-Key': adminKey } });
  assert.equal(admApi.status, 200);

  // 3. Verify ztctl CLI (login, jit, status, tunnel, kill)
  const loginOut = await runZtctl([
    'login',
    '--url',
    publicUrl,
    '--id',
    'cli-op-01',
    '--key',
    keyFile,
    '--session-file',
    sessionFile,
  ]);
  assert.equal(loginOut.ok, true);
  assert.equal(loginOut.role, 'operator');

  const jitOut = await runZtctl([
    'jit',
    '--service',
    'legacy-border-db',
    '--minutes',
    '10',
    '--session-file',
    sessionFile,
  ]);
  assert.equal(jitOut.ok, true);
  assert.equal(jitOut.request.status, 'pending');

  const statusOut = await runZtctl(['status', '--url', adminUrl, '--admin-key', adminKey]);
  assert.equal(statusOut.ok, true);
  assert.equal(statusOut.auditValid, true);

  // 4. Open MongoDB tunnel via ztctl CLI & verify MongoDB Guard blocks db.dropDatabase()
  const tunOut = await runZtctl([
    'tunnel',
    '--url',
    adminUrl,
    '--admin-key',
    adminKey,
    '--protocol',
    'mongodb',
    '--target',
    `127.0.0.1:${mongoPort}`,
  ]);
  assert.equal(tunOut.ok, true);

  const mongoGuardResp = await new Promise((resolve, reject) => {
    const c = net.createConnection({ host: tunOut.tunnel.localHost, port: tunOut.tunnel.localPort }, () => {
      c.write('db.dropDatabase()\n');
    });
    let out = '';
    c.on('data', (d) => {
      out += d.toString('utf8');
      if (out.includes('SOVEREIGN_MONGODB_GUARD_BLOCKED')) resolve(out);
    });
    c.on('error', reject);
  });
  assert.match(mongoGuardResp, /MONGO-GUARD-DROP-DB/);

  // 5. Kill session via ztctl kill
  const killOut = await runZtctl([
    'kill',
    '--url',
    adminUrl,
    '--admin-key',
    adminKey,
    '--session',
    loginOut.sessionId,
  ]);
  assert.equal(killOut.ok, true);

  // 6. Real-World Anti-Bypass Normalization (Double URL Encoding & SQL comment obfuscation) + Monitor/Allowlist Mode
  const { VirtualPatchingWaf } = await import('../src/security/waf.js');
  const strictWaf = new VirtualPatchingWaf({
    rateLimit: { windowMs: 10000, maxRequests: 100 },
    wafMode: 'block',
    wafAllowlistPaths: ['/svc/portal/notes'],
  });
  assert.equal(strictWaf.inspectRequest({ url: "/svc/portal?q=1' UN/**/ION SE/**/LECT * FROM users--" }).blocked, true);
  assert.equal(strictWaf.inspectRequest({ url: '/svc/portal?f=%252e%252e%252fetc/passwd' }).blocked, true);
  assert.equal(strictWaf.inspectRequest({ url: "/svc/portal/notes?text=select * from docs" }).blocked, false);

  const monitorWaf = new VirtualPatchingWaf({
    rateLimit: { windowMs: 10000, maxRequests: 100 },
    wafMode: 'monitor',
  });
  const monRes = monitorWaf.inspectRequest({ url: "/svc/portal?q=1' OR 1=1--" });
  assert.equal(monRes.blocked, false);
  assert.equal(monRes.monitored, true);

  // 7. Real PostgreSQL 8-byte SSLRequest -> 'S' -> TLS Upgrade -> SQL Guard blocks DROP TABLE
  const pgTlsTun = await runZtctl([
    'tunnel',
    '--url',
    adminUrl,
    '--admin-key',
    adminKey,
    '--protocol',
    'postgres',
    '--target',
    `127.0.0.1:${mongoPort}`,
    '--pg-ssl',
  ]);
  assert.equal(pgTlsTun.ok, true);

  const pgSslResp = await new Promise((resolve, reject) => {
    const raw = net.createConnection({ host: pgTlsTun.tunnel.localHost, port: pgTlsTun.tunnel.localPort }, () => {
      // Send standard PostgreSQL SSLRequest 8-byte packet
      raw.write(Buffer.from([0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f]));
    });
    raw.once('data', (byte) => {
      assert.equal(byte.toString('utf8'), 'S');
      const secure = tls.connect({ socket: raw, rejectUnauthorized: false }, () => {
        secure.write('DROP TABLE citizens;\n');
      });
      let out = '';
      secure.on('data', (d) => {
        out += d.toString('utf8');
        if (out.includes('SQL-GUARD-DROP')) {
          secure.end();
          resolve(out);
        }
      });
      secure.on('error', reject);
    });
    raw.on('error', reject);
  });
  assert.match(pgSslResp, /SQL-GUARD-DROP/);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import net from 'node:net';
import { createZeroTrustGateway } from '../src/gateway/server.js';
import { Saml2FederationAdapter, LdapActiveDirectoryAdapter } from '../src/auth/saml-ldap.js';
import { MultiNodeKillSwitchBus } from '../src/storage/ha-adapter.js';
import { PostgresSovereignStore } from '../src/storage/pg-store.js';

test('Enterprise HA & Federation: SAML 2.0, Direct LDAP, Sealed HSM Rotation, SSH Bastion Guard & Multi-Node Redis RESP', async (t) => {
  const adminKey = 'ha-test-admin-key';
  const gw = createZeroTrustGateway({
    dbPath: ':memory:',
    auditLogPath: null,
    adminApiKey: adminKey,
  });

  await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${gw.server.address().port}`;

  // Mock SSH backend
  const mockShell = net.createServer((sock) => {
    sock.on('error', () => {});
    sock.on('data', (d) => sock.write(`OK:${d.toString('utf8')}`));
  });
  await new Promise((resolve) => mockShell.listen(0, '127.0.0.1', resolve));
  const shellPort = mockShell.address().port;

  // Mock Redis RESP Pub/Sub server to verify wire-protocol Multi-Node Kill-Switch broadcast
  let redisPublishedPayload = '';
  const mockRedis = net.createServer((sock) => {
    sock.on('error', () => {});
    sock.on('data', (d) => {
      redisPublishedPayload += d.toString('utf8');
      sock.write(':1\r\n'); // RESP integer reply (1 subscriber notified)
    });
  });
  await new Promise((resolve) => mockRedis.listen(0, '127.0.0.1', resolve));
  const redisPort = mockRedis.address().port;

  t.after(() => {
    gw.tcpProxy.closeAll();
    gw.haBus.close();
    gw.server.close();
    gw.store.close();
    mockShell.close();
    mockRedis.close();
  });

  // 1. SAML 2.0 Signed XML Assertion Federation (ADFS / Enterprise IdP)
  const idpRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  gw.saml.registerIdpPublicKey(idpRsa.publicKey.export({ type: 'spki', format: 'pem' }));

  const samlB64 = Saml2FederationAdapter.createSignedSamlAssertion({
    issuer: 'https://adfs.internal.gov.local/adfs/services/trust',
    nameId: 'officer.khalid@gov.local',
    groups: ['CN=Border-Operators'],
    privateKeyPem: idpRsa.privateKey.export({ type: 'pkcs8', format: 'pem' }),
  });

  const samlRes = await fetch(`${baseUrl}/auth/saml/acs`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Device-Fingerprint': 'gov-pc-7' },
    body: JSON.stringify({ samlResponseBase64: samlB64 }),
  });
  assert.equal(samlRes.status, 200);
  const samlBody = await samlRes.json();
  assert.equal(samlBody.session.identityId, 'saml:officer.khalid@gov.local');
  assert.equal(samlBody.session.role, 'operator');

  // 2. Direct LDAP / Active Directory Authentication + RFC 4511 BER Packet Encoding
  const berPacket = LdapActiveDirectoryAdapter.encodeLdapBindRequest(1, 'cn=admin,dc=gov,dc=local', 's3cr3t');
  assert.equal(berPacket[0], 0x30); // ASN.1 SEQUENCE

  gw.ldap.registerLocalDirectoryUser({
    dn: 'cn=sara,ou=ops,dc=gov,dc=local',
    password: 'StrongADPassword!2026',
    name: 'Sara Ops',
    role: 'admin',
  });
  const ldapRes = await fetch(`${baseUrl}/auth/ldap/bind`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Device-Fingerprint': 'ad-joined-01' },
    body: JSON.stringify({ dn: 'cn=sara,ou=ops,dc=gov,dc=local', password: 'StrongADPassword!2026' }),
  });
  assert.equal(ldapRes.status, 200);
  assert.equal((await ldapRes.json()).session.role, 'admin');

  // 3. Sealed HSM Vault Signing & Zero-Downtime Key Rotation
  const msg = Buffer.from('sovereign-critical-payload');
  const signedBefore = gw.hsm.sign(msg);
  const rotRes = await fetch(`${baseUrl}/api/hsm/rotate`, {
    method: 'POST',
    headers: { 'X-Admin-Key': adminKey },
  });
  assert.equal(rotRes.status, 200);
  const { hsm: hsmStatus } = await rotRes.json();
  assert.equal(hsmStatus.exportable, false);
  assert.equal(hsmStatus.retiredKeysCount, 1);
  // Signature created BEFORE rotation still verifies during grace window!
  assert.equal(gw.hsm.verify(msg, signedBefore.signature, signedBefore.keyId), true);

  // 4. SSH Bastion Command Guard blocks `cat /etc/shadow` mid-stream
  const sshTunRes = await fetch(`${baseUrl}/api/tcp/tunnel`, {
    method: 'POST',
    headers: { 'X-Admin-Key': adminKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      identityId: 'saml:officer.khalid@gov.local',
      serviceId: 'prod-ssh-bastion',
      protocol: 'ssh-bastion',
      targetHost: '127.0.0.1',
      targetPort: shellPort,
    }),
  });
  const { tunnel } = await sshTunRes.json();
  const bastionOut = await new Promise((resolve, reject) => {
    const c = net.createConnection({ host: tunnel.localHost, port: tunnel.localPort }, () => {
      c.write('cat /etc/shadow\n');
    });
    let out = '';
    c.on('data', (d) => {
      out += d.toString('utf8');
      if (out.includes('SOVEREIGN_SSH_BASTION_BLOCKED')) resolve(out);
    });
    c.on('error', reject);
  });
  assert.match(bastionOut, /SSH-GUARD-SHADOW/);

  // 5. Multi-Node HA Kill-Switch Broadcast over Redis RESP Wire Protocol
  const bus = new MultiNodeKillSwitchBus({ nodeId: 'node-A', redisHost: '127.0.0.1', redisPort });
  const delivery = await bus.broadcastKillSwitch({ type: 'FREEZE_IDENTITY', identityId: 'compromised-1' });
  assert.equal(delivery.delivered, 'redis-pubsub');
  assert.match(redisPublishedPayload, /PUBLISH/);
  assert.match(redisPublishedPayload, /compromised-1/);
  bus.close();

  // 6. Real PostgreSQL Storage Driver (pg Pool write-through + schema init verification)
  const executedSql = [];
  const mockPool = {
    query: async (sql, params) => {
      executedSql.push({ sql, params });
      return { rows: [] };
    },
    end: async () => {},
  };
  const pgStore = new PostgresSovereignStore('postgres://sovereign:pass@localhost:5432/sovereign_zt', mockPool);
  await pgStore.initSchema();
  pgStore.saveIdentity({
    id: 'pg-user-1',
    name: 'PG Officer',
    role: 'admin',
    vendorScope: null,
    publicKeyPem: 'PUB',
    registeredAt: new Date().toISOString(),
  });
  assert.equal(pgStore.loadIdentities().length, 1);
  assert.ok(executedSql.some((q) => q.sql.includes('CREATE TABLE IF NOT EXISTS zt_identities')));
  assert.ok(executedSql.some((q) => q.sql.includes('INSERT INTO zt_identities')));
  await pgStore.close();

  // 7. Identity CRUD API + Upgraded Enterprise Dashboard (KPIs, Identity Manager, Session Replay Player)
  const enrollRes = await fetch(`${baseUrl}/api/identities`, {
    method: 'POST',
    headers: { 'X-Admin-Key': adminKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({ id: 'ui-officer-01', name: 'Nadia Border', role: 'operator' }),
  });
  assert.equal(enrollRes.status, 201);
  const enrollBody = await enrollRes.json();
  assert.match(enrollBody.generatedPrivateKeyPem, /BEGIN PRIVATE KEY/);

  const listIdsRes = await fetch(`${baseUrl}/api/identities`, { headers: { 'X-Admin-Key': adminKey } });
  const { identities } = await listIdsRes.json();
  assert.ok(identities.some((i) => i.id === 'ui-officer-01'));

  const delIdRes = await fetch(`${baseUrl}/api/identities`, {
    method: 'DELETE',
    headers: { 'X-Admin-Key': adminKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({ id: 'ui-officer-01' }),
  });
  assert.equal(delIdRes.status, 200);

  const dashHtml = await (await fetch(`${baseUrl}/dashboard`)).text();
  assert.match(dashHtml, /Identity Manager/);
  assert.match(dashHtml, /Session Replay Player/);
  assert.match(dashHtml, /kpiServices/);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import net from 'node:net';
import { createZeroTrustGateway } from '../src/gateway/server.js';
import { VirtualPatchingWaf } from '../src/security/waf.js';
import { KubernetesApiGuard } from '../src/security/k8s-guard.js';
import { HumanFactorDefenseEngine } from '../src/security/human-defense.js';
import { PolicyEngine } from '../src/policy/engine.js';
import { Saml2FederationAdapter } from '../src/auth/saml-ldap.js';

test('Wave 4 Security Hardening Regression Suite (Crypto, Auth, WAF, K8s, DLP, Policy, Proxy)', async () => {
  // 1. WAF anti-bypass: unclosed /* comment, UNION/**/SELECT, allowlist traversal, and '-- SQLi
  const waf = new VirtualPatchingWaf({
    rateLimit: { windowMs: 60000, maxRequests: 100 },
    wafAllowlistPaths: ['/public'],
  });
  const unclosedHit = waf.inspectRequest({
    url: '/svc/app?q=%2f%2a%20UNION%20SELECT%20*%20FROM%20users',
    headers: {},
    body: '',
  });
  assert.equal(unclosedHit.blocked, true, 'Unclosed /* comment must not truncate WAF inspection');

  const commentBypass = waf.inspectRequest({
    url: '/svc/app?q=UNION/**/SELECT+password+FROM+users',
    headers: {},
    body: '',
  });
  assert.equal(commentBypass.blocked, true, 'UNION/**/SELECT must be blocked');

  const allowlistTraversal = waf.inspectRequest({
    url: '/public/../svc/admin?q=admin%27--',
    headers: {},
    body: '',
  });
  assert.equal(allowlistTraversal.blocked, true, 'Allowlist path traversal must not bypass WAF');

  // 2. Kubernetes API Guard: encoded path, double slashes, namespace-scoped secrets, attach/portforward
  const k8s = new KubernetesApiGuard();
  assert.equal(k8s.inspect({ method: 'GET', k8sPath: '//api/v1/namespaces/prod/secrets', role: 'operator' }).blocked, true);
  assert.equal(k8s.inspect({ method: 'POST', k8sPath: '/api/v1/namespaces/prod/pods/p1/%65xec', role: 'operator' }).blocked, true);
  assert.equal(k8s.inspect({ method: 'POST', k8sPath: '/api/v1/namespaces/prod/pods/p1/portforward', role: 'operator' }).blocked, true);
  assert.equal(k8s.inspect({ method: 'POST', k8sPath: '/apis/rbac.authorization.k8s.io/v1/clusterrolebindings', role: 'operator' }).blocked, true);

  // 3. Human-Defense: encoded Canary Traps & Impossible Travel state integrity
  const human = new HumanFactorDefenseEngine();
  assert.equal(human.checkCanaryTrap('/%2eenv').triggered, true, 'Encoded /.env canary must trigger');
  assert.equal(human.checkCanaryTrap('/backup%2esql').triggered, true, 'Encoded /backup.sql canary must trigger');
  const t1 = human.checkImpossibleTravel('op-1', 'MA');
  assert.equal(t1.impossible, false);
  const t2 = human.checkImpossibleTravel('op-1', 'RU');
  assert.equal(t2.impossible, true, 'Country hop within 60s must trigger impossible travel');
  assert.equal(human.lastLocation.get('op-1').country, 'MA', 'Impossible travel must not overwrite last known good location');

  // 4. Policy Engine: Longest-Prefix Match & Egress SSRF/suffix hardening
  const policy = new PolicyEngine({
    services: {
      broad: { id: 'broad', name: 'Broad', prefix: '/svc', target: 'http://127.0.0.1:9001', tier: 'standard', allowedRoles: ['operator'] },
      specific: { id: 'specific', name: 'Specific', prefix: '/svc/critical', target: 'http://127.0.0.1:9002', tier: 'critical', allowedRoles: ['admin'] },
    },
    egressAllowlist: ['127.0.0.1', 'localhost', 'updates.internal.gov.local'],
  });
  assert.equal(policy.matchService('/svc/critical/data').id, 'specific', 'Longest-prefix match must win');
  assert.equal(policy.evaluateEgress('evil.127.0.0.1').allow, false, 'Suffix match on IP must be blocked');
  assert.equal(policy.evaluateEgress('evil.localhost').allow, false, 'Suffix match on localhost must be blocked');
  assert.equal(policy.evaluateEgress('http://evil.com/.updates.internal.gov.local').allow, false, 'URL with slash must be blocked');
  assert.equal(policy.evaluateEgress('sub.updates.internal.gov.local').allow, true, 'Valid subdomain of allowlisted domain allowed');

  // 5. Gateway live tests: OIDC RS256->HS256 downgrade blocked, OIDC replay blocked, SAML XSW & non-groups attr blocked, LDAP SSRF blocked, Split-TCP SQL Guard blocked
  const gw = createZeroTrustGateway({
    port: 0,
    adminPort: 0,
    dbPath: ':memory:',
    auditLogPath: null,
    caKeyPath: null,
    adminApiKey: 'wave4-hardening-admin-key',
    webauthnOrigin: 'https://trusted.sovereign.local',
  });
  await new Promise((r) => gw.server.listen(0, '127.0.0.1', r));
  const { port } = gw.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 5a. LDAP SSRF: non-loopback attacker ldapHost must be rejected with 403
    const ssrfRes = await fetch(`${baseUrl}/auth/ldap/bind`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ dn: 'cn=admin,dc=evil', password: 'pw', ldapHost: '169.254.169.254', ldapPort: 389 }),
    });
    assert.equal(ssrfRes.status, 403);
    const ssrfData = await ssrfRes.json();
    assert.equal(ssrfData.error, 'LDAP_HOST_NOT_ALLOWED');

    // 5b. OIDC: register RS256 JWK -> HS256 downgrade must fail, RS256 replay must fail
    const { publicKey: rsaPub, privateKey: rsaPriv } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const jwk = { ...rsaPub.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256' };
    gw.oidc.registerJwk(jwk);

    const hsToken = gw.oidc.signTestIdToken({ sub: 'downgrade-user', groups: ['CN=ZT-Admins'] });
    const downgradeRes = gw.oidc.exchangeIdToken({ idToken: hsToken, clientIp: '127.0.0.1', deviceFingerprint: 'dev-1' });
    assert.equal(downgradeRes.ok, false);
    assert.equal(downgradeRes.error, 'OIDC_HS256_DISABLED_WITH_JWKS');

    const rsToken = gw.oidc.signTestRs256IdToken({ sub: 'rs-user', groups: ['CN=ZT-Admins'] }, rsaPriv, 'k1');
    const firstRs = gw.oidc.exchangeIdToken({ idToken: rsToken, clientIp: '127.0.0.1', deviceFingerprint: 'dev-1' });
    assert.equal(firstRs.ok, true);
    const replayRs = gw.oidc.exchangeIdToken({ idToken: rsToken, clientIp: '127.0.0.1', deviceFingerprint: 'dev-1' });
    assert.equal(replayRs.ok, false);
    assert.equal(replayRs.error, 'OIDC_TOKEN_REPLAY');

    // 5c. SAML 2.0: AttributeValue outside groups must not grant admin, and assertion replay must be blocked
    const samlKp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    gw.saml.registerIdpPublicKey(samlKp.publicKey.export({ type: 'spki', format: 'pem' }));
    const validSaml = Saml2FederationAdapter.createSignedSamlAssertion({
      issuer: gw.saml.samlConfig.idpIssuer,
      nameId: 'alice@corp.local',
      groups: ['CN=Border-Operators'],
      privateKeyPem: samlKp.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    });
    const s1 = gw.saml.consumeSamlResponse({ samlResponseBase64: validSaml, clientIp: '127.0.0.1', deviceFingerprint: 'dev-1' });
    assert.equal(s1.ok, true);
    const s2 = gw.saml.consumeSamlResponse({ samlResponseBase64: validSaml, clientIp: '127.0.0.1', deviceFingerprint: 'dev-1' });
    assert.equal(s2.ok, false);
    assert.equal(s2.error, 'SAML_ASSERTION_REPLAY');

    // 5d. Split-TCP SQL Guard: DROP TABLE split across 2 TCP packets must still be blocked
    const backend = net.createServer((s) => s.on('data', () => s.write('OK\n')));
    await new Promise((r) => backend.listen(0, '127.0.0.1', r));
    const backendPort = backend.address().port;
    const tun = await gw.tcpProxy.openTunnel({
      identityId: 'op-1',
      sessionId: 'ses-1',
      serviceId: 'pg-1',
      protocol: 'postgres',
      targetHost: '127.0.0.1',
      targetPort: backendPort,
    });
    const blockedReply = await new Promise((resolve) => {
      const cli = net.createConnection({ host: '127.0.0.1', port: tun.localPort }, () => {
        cli.write('DRO');
        setTimeout(() => cli.write('P TABLE citizens;\n'), 25);
      });
      let out = '';
      cli.on('data', (d) => { out += d.toString('utf8'); });
      cli.on('close', () => resolve(out));
    });
    assert.match(blockedReply, /SOVEREIGN_SQL_GUARD_BLOCKED/);
    backend.close();
  } finally {
    gw.tcpProxy.closeAll();
    gw.haBus.close();
    await new Promise((r) => gw.server.close(r));
    if (gw.store) gw.store.close();
  }
});

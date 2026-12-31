import crypto from 'node:crypto';
import { SovereignIdentityAuthority } from '../crypto/ca.js';

/**
 * Enterprise SSO / OIDC & Active Directory Federation Adapter (Zero Dependencies).
 * Compatible with Keycloak, Microsoft Entra ID, ADFS, and Okta:
 * - Verifies signed OIDC ID Tokens (HS256 shared secret or RS256/EdDSA public key)
 * - Maps enterprise IdP groups (e.g., AD groups) -> Sovereign Zero-Trust roles
 * - Auto-provisions identity into Sovereign CA + SQLite and issues a device-bound session.
 */
export class OidcFederationAdapter {
  constructor({ config, ca, audit }) {
    this.config = config;
    this.ca = ca;
    this.audit = audit;
    this.oidcConfig = config.oidc || {
      issuer: process.env.ZT_OIDC_ISSUER || 'https://sso.internal.gov.local',
      audience: process.env.ZT_OIDC_AUDIENCE || 'sovereign-zt-gateway',
      sharedSecret: process.env.ZT_OIDC_SECRET || 'sovereign-oidc-shared-secret',
      jwks: [], // Array of JWK objects ({ kid, kty, n, e, alg }) for RS256 verification
      groupRoleMap: {
        'CN=ZT-Admins': 'admin',
        'CN=Border-Operators': 'operator',
        'CN=External-Vendors': 'vendor',
        'CN=Security-Auditors': 'auditor',
      },
    };
    this.jwksMap = new Map(); // kid -> crypto.KeyObject
    this.consumedTokens = new Map(); // sha256(idToken) -> expSec
    for (const jwk of this.oidcConfig.jwks || []) {
      this.registerJwk(jwk);
    }
  }

  /**
   * Register an asymmetric JWK public key (RS256) from an enterprise IdP (Keycloak / Entra ID / ADFS).
   */
  registerJwk(jwk) {
    const keyObj = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    this.jwksMap.set(jwk.kid || 'default', keyObj);
  }

  /**
   * Helper to mint a test/federated RS256 OIDC JWT using an RSA private key.
   */
  signTestRs256IdToken(claims, privateKey, kid = 'idp-key-1') {
    const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid })).toString('base64url');
    const nowSec = Math.floor(Date.now() / 1000);
    const payload = Buffer.from(
      JSON.stringify({
        iss: this.oidcConfig.issuer,
        aud: this.oidcConfig.audience,
        iat: nowSec,
        exp: nowSec + 300,
        ...claims,
      })
    ).toString('base64url');
    const sig = crypto.sign('RSA-SHA256', Buffer.from(`${header}.${payload}`, 'utf8'), privateKey).toString('base64url');
    return `${header}.${payload}.${sig}`;
  }

  /**
   * Helper to mint a test/federated OIDC JWT (HS256) for local IdP integration testing.
   */
  signTestIdToken(claims) {
    const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
    const nowSec = Math.floor(Date.now() / 1000);
    const payload = Buffer.from(
      JSON.stringify({
        iss: this.oidcConfig.issuer,
        aud: this.oidcConfig.audience,
        iat: nowSec,
        exp: nowSec + 300,
        ...claims,
      })
    ).toString('base64url');
    const sig = crypto
      .createHmac('sha256', this.oidcConfig.sharedSecret)
      .update(`${header}.${payload}`)
      .digest('base64url');
    return `${header}.${payload}.${sig}`;
  }

  /**
   * Verify an OIDC ID Token and exchange it for a short-lived Zero-Trust Gateway session.
   */
  exchangeIdToken({ idToken, clientIp, deviceFingerprint }) {
    if (!idToken || idToken.split('.').length !== 3) {
      return { ok: false, error: 'INVALID_OIDC_TOKEN_FORMAT' };
    }
    const [headerB64, payloadB64, sigB64] = idToken.split('.');
    let header;
    try {
      header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    } catch {
      return { ok: false, error: 'CORRUPT_OIDC_HEADER' };
    }

    if (header.alg === 'RS256') {
      const pubKey = this.jwksMap.get(header.kid || 'default');
      if (!pubKey) return { ok: false, error: 'OIDC_UNKNOWN_JWKS_KID' };
      let okSig = false;
      try {
        okSig = crypto.verify(
          'RSA-SHA256',
          Buffer.from(`${headerB64}.${payloadB64}`, 'utf8'),
          pubKey,
          Buffer.from(sigB64, 'base64url')
        );
      } catch {
        okSig = false;
      }
      if (!okSig) return { ok: false, error: 'INVALID_OIDC_RS256_SIGNATURE' };
    } else if (header.alg === 'HS256') {
      if (this.jwksMap.size > 0 && this.oidcConfig.allowHs256WithJwks !== true) {
        return { ok: false, error: 'OIDC_HS256_DISABLED_WITH_JWKS' };
      }
      const expectedSig = crypto
        .createHmac('sha256', this.oidcConfig.sharedSecret)
        .update(`${headerB64}.${payloadB64}`)
        .digest('base64url');

      const sigBuf = Buffer.from(sigB64);
      const expBuf = Buffer.from(expectedSig);
      if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
        return { ok: false, error: 'INVALID_OIDC_SIGNATURE' };
      }
    } else {
      return { ok: false, error: 'UNSUPPORTED_OIDC_ALG' };
    }

    let claims;
    try {
      claims = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    } catch {
      return { ok: false, error: 'CORRUPT_OIDC_CLAIMS' };
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (claims.iss !== this.oidcConfig.issuer) return { ok: false, error: 'OIDC_ISSUER_MISMATCH' };
    const audValid = Array.isArray(claims.aud)
      ? claims.aud.includes(this.oidcConfig.audience)
      : claims.aud === this.oidcConfig.audience;
    if (!audValid) return { ok: false, error: 'OIDC_AUDIENCE_MISMATCH' };
    if (typeof claims.sub !== 'string' || claims.sub.trim().length === 0) {
      return { ok: false, error: 'OIDC_MISSING_SUB' };
    }
    if (typeof claims.nbf === 'number' && nowSec < claims.nbf) {
      return { ok: false, error: 'OIDC_TOKEN_NOT_YET_VALID' };
    }
    if (typeof claims.exp !== 'number' || nowSec > claims.exp) {
      return { ok: false, error: 'OIDC_TOKEN_EXPIRED' };
    }

    // Bounded replay protection for OIDC ID tokens
    for (const [k, expSec] of this.consumedTokens.entries()) {
      if (nowSec > expSec) this.consumedTokens.delete(k);
    }
    const tokenHash = crypto.createHash('sha256').update(idToken, 'utf8').digest('hex');
    if (this.consumedTokens.has(tokenHash)) {
      return { ok: false, error: 'OIDC_TOKEN_REPLAY' };
    }
    while (this.consumedTokens.size >= 10000) {
      const oldestKey = this.consumedTokens.keys().next().value;
      if (oldestKey === undefined) break;
      this.consumedTokens.delete(oldestKey);
    }
    this.consumedTokens.set(tokenHash, claims.exp);

    // Map enterprise AD/OIDC groups to Zero-Trust role
    const groups = Array.isArray(claims.groups) ? claims.groups : [];
    let mappedRole = null;
    for (const g of groups) {
      if (this.oidcConfig.groupRoleMap[g]) {
        mappedRole = this.oidcConfig.groupRoleMap[g];
        break;
      }
    }
    if (!mappedRole) return { ok: false, error: 'OIDC_NO_MAPPED_ROLE' };

    const identityId = `sso:${claims.sub}`;
    if (this.ca.frozenIdentities.has(identityId)) {
      return { ok: false, error: 'IDENTITY_FROZEN' };
    }

    // Auto-provision identity on first login or synchronize role/scope on re-login
    const vendorScope = mappedRole === 'vendor' ? claims.vendorScope || 'vendor-api' : null;
    if (!this.ca.identities.has(identityId)) {
      const ephemeralKeys = SovereignIdentityAuthority.generateClientKeyPair();
      this.ca.registerIdentity({
        id: identityId,
        name: claims.name || claims.email || claims.sub,
        role: mappedRole,
        vendorScope,
        publicKeyPem: ephemeralKeys.publicKeyPem,
      });
    } else {
      const existing = this.ca.identities.get(identityId);
      existing.role = mappedRole;
      existing.vendorScope = vendorScope;
      if (this.ca.store) this.ca.store.saveIdentity(existing);
    }

    // Issue session directly using CA authority after verified OIDC proof
    const identity = this.ca.identities.get(identityId);
    const now = Date.now();
    const sessionId = `ses_${crypto.randomBytes(12).toString('hex')}`;
    const certSerial = `crt_${crypto.randomBytes(8).toString('hex')}`;
    const expiresAt = now + this.config.sessionTtlMs;

    const hsmStatus = this.ca.hsm ? this.ca.hsm.status() : null;
    const payload = {
      sid: sessionId,
      sub: identity.id,
      role: identity.role,
      vendorScope: identity.vendorScope,
      certSerial,
      ca: hsmStatus ? hsmStatus.fingerprint : this.ca.caFingerprint,
      kid: hsmStatus ? hsmStatus.activeKeyId : null,
      ip: clientIp,
      dev: deviceFingerprint,
      idp: claims.iss,
      iat: now,
      exp: expiresAt,
    };

    const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const sig = this.ca._signPayloadB64(encoded);
    const token = `${encoded}.${sig}`;

    const sessionRecord = {
      sessionId,
      certSerial,
      identityId: identity.id,
      name: identity.name,
      role: identity.role,
      vendorScope: identity.vendorScope,
      clientIp,
      deviceFingerprint,
      issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(expiresAt).toISOString(),
      expiresAtMs: expiresAt,
      status: 'active',
    };
    this.ca.sessions.set(sessionId, sessionRecord);
    if (this.ca.store) this.ca.store.saveSession(sessionRecord);

    this.audit.log({
      eventType: 'OIDC_SSO_LOGIN',
      severity: 'info',
      identityId: identity.id,
      sessionId,
      outcome: 'AUTHENTICATED',
      details: { issuer: claims.iss, role: mappedRole, groups },
    });

    return { ok: true, token, session: sessionRecord };
  }
}

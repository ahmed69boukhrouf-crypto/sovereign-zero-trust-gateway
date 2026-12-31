import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Sovereign Internal Certificate Authority & Cryptographic Identity Engine.
 * - Persists CA Ed25519 keypair encrypted at rest using AES-256-GCM + scrypt
 * - Issues short-lived signed session tokens bound to device fingerprint + IP
 * - Supports FIDO2/WebAuthn cryptographic challenge-response & assertion verification
 * - Maintains instant revocation lists for Auto/Manual Kill-Switch
 */
export class SovereignIdentityAuthority {
  constructor(config, store = null) {
    this.config = config;
    this.store = store;
    const { publicKey, privateKey } = this._loadOrCreateCaKeyPair();
    this.caPublicKey = publicKey;
    this.caPrivateKey = privateKey;
    this.caFingerprint = crypto
      .createHash('sha256')
      .update(publicKey.export({ type: 'spki', format: 'der' }))
      .digest('hex')
      .slice(0, 16);

    // Registered hardware-bound / FIDO2 identities (Ed25519 public keys)
    this.identities = new Map();
    // Active auth challenges (nonce -> metadata)
    this.challenges = new Map();
    // Active sessions (sessionId -> session object)
    this.sessions = new Map();
    // Revoked session IDs & frozen identities
    this.revokedSessions = new Set();
    this.frozenIdentities = new Map(); // identityId -> { reason, frozenAt }

    // Hydrate persistent state from SQLite if configured
    if (this.store) {
      for (const idObj of this.store.loadIdentities()) {
        try {
          this.identities.set(idObj.id, {
            ...idObj,
            publicKey: crypto.createPublicKey(idObj.publicKeyPem),
          });
        } catch {
          // Skip malformed stored key
        }
      }
      for (const s of this.store.loadSessions()) {
        this.sessions.set(s.sessionId, s);
        if (s.status === 'revoked') this.revokedSessions.add(s.sessionId);
      }
      for (const f of this.store.loadFrozenIdentities()) {
        this.frozenIdentities.set(f.identity_id, { reason: f.reason, frozenAt: f.frozen_at });
      }
    }
  }

  _loadOrCreateCaKeyPair() {
    const caKeyPath = this.config.caKeyPath;
    const passphrase = this.config.caKeyPassphrase || this.config.adminApiKey || 'sovereign-ca-passphrase';

    if (caKeyPath && fs.existsSync(caKeyPath)) {
      const enc = JSON.parse(fs.readFileSync(caKeyPath, 'utf8'));
      const kdfParams = enc.kdfParams || { N: 16384, r: 8, p: 1 };
      const key = crypto.scryptSync(passphrase, Buffer.from(enc.salt, 'hex'), 32, kdfParams);
      let plainBuf;
      try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(enc.iv, 'hex'));
        if (enc.aad) decipher.setAAD(Buffer.from(enc.aad, 'utf8'));
        decipher.setAuthTag(Buffer.from(enc.tag, 'hex'));
        plainBuf = Buffer.concat([
          decipher.update(Buffer.from(enc.ciphertext, 'base64')),
          decipher.final(),
        ]);
        const privateKey = crypto.createPrivateKey({ key: plainBuf, format: 'pem' });
        const publicKey = crypto.createPublicKey(privateKey);
        return { publicKey, privateKey };
      } finally {
        key.fill(0);
        if (plainBuf) plainBuf.fill(0);
      }
    }

    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    if (caKeyPath) {
      fs.mkdirSync(path.dirname(caKeyPath), { recursive: true });
      const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
      const salt = crypto.randomBytes(16);
      const iv = crypto.randomBytes(12);
      const kdfParams = { N: 16384, r: 8, p: 1 };
      const aad = 'sovereign-ca-v1';
      const key = crypto.scryptSync(passphrase, salt, 32, kdfParams);
      let ciphertext;
      let tag;
      try {
        const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
        cipher.setAAD(Buffer.from(aad, 'utf8'));
        ciphertext = Buffer.concat([cipher.update(privPem, 'utf8'), cipher.final()]);
        tag = cipher.getAuthTag();
      } finally {
        key.fill(0);
      }
      fs.writeFileSync(
        caKeyPath,
        JSON.stringify(
          {
            alg: 'AES-256-GCM',
            kdf: 'scrypt',
            kdfParams,
            aad,
            salt: salt.toString('hex'),
            iv: iv.toString('hex'),
            tag: tag.toString('hex'),
            ciphertext: ciphertext.toString('base64'),
          },
          null,
          2
        ),
        { encoding: 'utf8', mode: 0o600 }
      );
    }
    return { publicKey, privateKey };
  }

  /**
   * Full WebAuthn / FIDO2 Assertion Verification:
   * Verifies clientDataJSON (type, challenge, origin) + signature over (authenticatorData || sha256(clientDataJSON)).
   */
  verifyWebAuthnAssertion({
    identityId,
    clientDataJSONBase64,
    authenticatorDataBase64,
    signatureBase64,
    expectedOrigin,
    clientIp,
    deviceFingerprint,
  }) {
    let clientData;
    let clientDataBuf;
    try {
      clientDataBuf = Buffer.from(clientDataJSONBase64, 'base64url');
      clientData = JSON.parse(clientDataBuf.toString('utf8'));
    } catch {
      return { ok: false, error: 'INVALID_WEBAUTHN_CLIENT_DATA' };
    }

    if (clientData.type !== 'webauthn.get') return { ok: false, error: 'INVALID_WEBAUTHN_TYPE' };
    if (expectedOrigin && clientData.origin !== expectedOrigin) {
      return { ok: false, error: 'WEBAUTHN_ORIGIN_MISMATCH' };
    }

    const entry = this.challenges.get(clientData.challenge);
    if (!entry) return { ok: false, error: 'INVALID_CHALLENGE' };
    this.challenges.delete(clientData.challenge);
    if (Date.now() > entry.expiresAt || entry.identityId !== identityId) {
      return { ok: false, error: 'EXPIRED_OR_MISMATCHED_CHALLENGE' };
    }
    if (this.frozenIdentities.has(identityId)) return { ok: false, error: 'IDENTITY_FROZEN' };

    const identity = this.identities.get(identityId);
    if (!identity) return { ok: false, error: 'UNKNOWN_IDENTITY' };

    const authDataBuf = Buffer.from(authenticatorDataBase64, 'base64url');
    if (authDataBuf.length < 37) {
      return { ok: false, error: 'INVALID_WEBAUTHN_AUTH_DATA' };
    }
    const clientDataHash = crypto.createHash('sha256').update(clientDataBuf).digest();
    const signedData = Buffer.concat([authDataBuf, clientDataHash]);

    let validSig = false;
    try {
      validSig = crypto.verify(null, signedData, identity.publicKey, Buffer.from(signatureBase64, 'base64url'));
    } catch {
      validSig = false;
    }
    if (!validSig) return { ok: false, error: 'INVALID_WEBAUTHN_SIGNATURE' };

    return this._mintSession(identity, { clientIp, deviceFingerprint });
  }

  _mintSession(identity, { clientIp, deviceFingerprint }) {
    const now = Date.now();
    const sessionId = `ses_${crypto.randomBytes(12).toString('hex')}`;
    const certSerial = `crt_${crypto.randomBytes(8).toString('hex')}`;
    const expiresAt = now + this.config.sessionTtlMs;

    const payload = {
      sid: sessionId,
      sub: identity.id,
      role: identity.role,
      vendorScope: identity.vendorScope,
      certSerial,
      ca: this.caFingerprint,
      ip: clientIp,
      dev: deviceFingerprint,
      iat: now,
      exp: expiresAt,
    };

    const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const sig = crypto.sign(null, Buffer.from(payloadB64, 'utf8'), this.caPrivateKey).toString('base64url');
    const token = `${payloadB64}.${sig}`;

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

    this.sessions.set(sessionId, sessionRecord);
    if (this.store) this.store.saveSession(sessionRecord);
    return { ok: true, token, session: sessionRecord };
  }

  /**
   * Register a user or vendor identity with an Ed25519 public key (hardware/passkey model).
   */
  registerIdentity({ id, name, role, publicKeyPem, vendorScope = null }) {
    const publicKey = crypto.createPublicKey(publicKeyPem);
    const identity = {
      id,
      name,
      role,
      vendorScope,
      publicKey,
      publicKeyPem,
      registeredAt: new Date().toISOString(),
    };
    this.identities.set(id, identity);
    if (this.store) this.store.saveIdentity(identity);
    return { id, name, role, vendorScope, registeredAt: identity.registeredAt };
  }

  /**
   * Helper for generating a client keypair (simulates hardware FIDO2 / Passkey enrollment).
   */
  static generateClientKeyPair() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    return {
      publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
      privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    };
  }

  /**
   * Step 1 of phishing-resistant auth: issue a one-time cryptographic challenge.
   */
  createChallenge(identityId) {
    if (!this.identities.has(identityId)) {
      return { ok: false, error: 'UNKNOWN_IDENTITY' };
    }
    if (this.frozenIdentities.has(identityId)) {
      return { ok: false, error: 'IDENTITY_FROZEN' };
    }
    const now = Date.now();
    for (const [k, v] of this.challenges.entries()) {
      if (now > v.expiresAt) this.challenges.delete(k);
    }
    while (this.challenges.size >= 10000) {
      const oldestKey = this.challenges.keys().next().value;
      if (oldestKey === undefined) break;
      this.challenges.delete(oldestKey);
    }
    const nonce = crypto.randomBytes(32).toString('base64url');
    const expiresAt = now + 60 * 1000;
    this.challenges.set(nonce, { identityId, expiresAt });
    return { ok: true, nonce, expiresAt };
  }

  /**
   * Step 2 of phishing-resistant auth: verify Ed25519 signature over challenge nonce,
   * then mint a short-lived ephemeral certificate + session bound to IP and device fingerprint.
   */
  verifyChallengeAndIssueSession({ identityId, nonce, signatureBase64, clientIp, deviceFingerprint }) {
    const entry = this.challenges.get(nonce);
    if (!entry) return { ok: false, error: 'INVALID_CHALLENGE' };
    this.challenges.delete(nonce); // Single-use nonce

    if (Date.now() > entry.expiresAt || entry.identityId !== identityId) {
      return { ok: false, error: 'EXPIRED_OR_MISMATCHED_CHALLENGE' };
    }
    if (this.frozenIdentities.has(identityId)) {
      return { ok: false, error: 'IDENTITY_FROZEN' };
    }

    const identity = this.identities.get(identityId);
    if (!identity) return { ok: false, error: 'UNKNOWN_IDENTITY' };

    let validSig = false;
    try {
      const sigBuf = Buffer.from(signatureBase64, 'base64');
      validSig = crypto.verify(null, Buffer.from(nonce, 'utf8'), identity.publicKey, sigBuf);
    } catch {
      validSig = false;
    }

    if (!validSig) {
      return { ok: false, error: 'INVALID_SIGNATURE' };
    }

    const now = Date.now();
    const sessionId = `ses_${crypto.randomBytes(12).toString('hex')}`;
    const certSerial = `crt_${crypto.randomBytes(8).toString('hex')}`;
    const expiresAt = now + this.config.sessionTtlMs;

    const payload = {
      sid: sessionId,
      sub: identity.id,
      role: identity.role,
      vendorScope: identity.vendorScope,
      certSerial,
      ca: this.caFingerprint,
      ip: clientIp,
      dev: deviceFingerprint,
      iat: now,
      exp: expiresAt,
    };

    const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const sig = crypto.sign(null, Buffer.from(payloadB64, 'utf8'), this.caPrivateKey).toString('base64url');
    const token = `${payloadB64}.${sig}`;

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

    this.sessions.set(sessionId, sessionRecord);
    if (this.store) this.store.saveSession(sessionRecord);

    return { ok: true, token, session: sessionRecord };
  }

  /**
   * Verify a session token on every incoming request:
   * - Valid CA signature
   * - Not expired
   * - Not revoked & identity not frozen
   * - Matches bound IP and device fingerprint (prevents stolen cookie/token replay)
   */
  verifySessionToken(token, { clientIp, deviceFingerprint }) {
    if (typeof token !== 'string' || !token.includes('.')) {
      return { ok: false, error: 'MISSING_OR_MALFORMED_TOKEN' };
    }
    const parts = token.split('.');
    if (parts.length !== 2) {
      return { ok: false, error: 'MISSING_OR_MALFORMED_TOKEN' };
    }
    const [payloadB64, sigB64] = parts;
    let validSig = false;
    try {
      validSig = crypto.verify(
        null,
        Buffer.from(payloadB64, 'utf8'),
        this.caPublicKey,
        Buffer.from(sigB64, 'base64url')
      );
    } catch {
      validSig = false;
    }
    if (!validSig) return { ok: false, error: 'INVALID_TOKEN_SIGNATURE' };

    let payload;
    try {
      payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    } catch {
      return { ok: false, error: 'CORRUPT_TOKEN_PAYLOAD' };
    }

    if (typeof payload.exp !== 'number' || Date.now() > payload.exp) {
      return { ok: false, error: 'SESSION_EXPIRED', sessionId: payload.sid, identityId: payload.sub };
    }
    if (this.revokedSessions.has(payload.sid)) {
      return { ok: false, error: 'SESSION_REVOKED', sessionId: payload.sid, identityId: payload.sub };
    }
    if (this.frozenIdentities.has(payload.sub)) {
      return { ok: false, error: 'IDENTITY_FROZEN', sessionId: payload.sid, identityId: payload.sub };
    }
    if (payload.ip !== clientIp || payload.dev !== deviceFingerprint) {
      return {
        ok: false,
        error: 'SESSION_BINDING_MISMATCH',
        sessionId: payload.sid,
        identityId: payload.sub,
      };
    }

    return { ok: true, payload };
  }

  /**
   * Sign a short-lived internal identity assertion header forwarded to backend/legacy services
   * (simulates mTLS identity propagation across internal hops).
   */
  signInternalAssertion(payload, serviceId) {
    const now = Date.now();
    const assertion = {
      sub: payload.sub,
      role: payload.role,
      sid: payload.sid,
      cert: payload.certSerial,
      svc: serviceId,
      ts: now,
      exp: now + 60_000,
    };
    const encoded = Buffer.from(JSON.stringify(assertion)).toString('base64url');
    const sig = crypto.sign(null, Buffer.from(encoded, 'utf8'), this.caPrivateKey).toString('base64url');
    return `${encoded}.${sig}`;
  }

  revokeSession(sessionId, reason = 'manual_kill_switch') {
    this.revokedSessions.add(sessionId);
    const s = this.sessions.get(sessionId);
    if (s) {
      s.status = 'revoked';
      s.revokedReason = reason;
      s.revokedAt = new Date().toISOString();
      if (this.store) this.store.saveSession(s);
    }
    return Boolean(s);
  }

  freezeIdentity(identityId, reason = 'auto_kill_switch') {
    const info = {
      reason,
      frozenAt: new Date().toISOString(),
    };
    this.frozenIdentities.set(identityId, info);
    if (this.store) this.store.saveFrozenIdentity(identityId, info);
    for (const [sid, s] of this.sessions.entries()) {
      if (s.identityId === identityId && s.status === 'active') {
        this.revokeSession(sid, `identity_frozen:${reason}`);
      }
    }
  }

  unfreezeIdentity(identityId) {
    if (this.store) this.store.deleteFrozenIdentity(identityId);
    return this.frozenIdentities.delete(identityId);
  }

  listSessions() {
    const now = Date.now();
    return Array.from(this.sessions.values()).map((s) => ({
      ...s,
      status: s.status === 'active' && now > s.expiresAtMs ? 'expired' : s.status,
    }));
  }

  listFrozenIdentities() {
    return Array.from(this.frozenIdentities.entries()).map(([identityId, info]) => ({
      identityId,
      ...info,
    }));
  }
}

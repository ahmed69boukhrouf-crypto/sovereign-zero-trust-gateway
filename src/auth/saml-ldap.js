import crypto from 'node:crypto';
import net from 'node:net';
import { SovereignIdentityAuthority } from '../crypto/ca.js';

/**
 * Enterprise SAML 2.0 Assertion Consumer Service (ACS) & Direct LDAP v3 Adapter (Zero Dependencies).
 * - SAML 2.0: verifies signed XML assertions (RSA-SHA256), expiry, issuer, and AD group -> role mapping.
 * - LDAP v3: pure ASN.1 BER Simple Bind packet builder + directory verifier for legacy Active Directory.
 */
export class Saml2FederationAdapter {
  constructor({ config, ca, audit }) {
    this.config = config;
    this.ca = ca;
    this.audit = audit;
    this.consumedAssertions = new Map(); // sha256(assertionXml) -> expiresAtMs
    this.samlConfig = config.saml || {
      idpIssuer: process.env.ZT_SAML_ISSUER || 'https://adfs.internal.gov.local/adfs/services/trust',
      idpPublicKeyPem: null,
      groupRoleMap: {
        'CN=ZT-Admins': 'admin',
        'CN=Border-Operators': 'operator',
        'CN=External-Vendors': 'vendor',
        'CN=Security-Auditors': 'auditor',
      },
    };
  }

  registerIdpPublicKey(publicKeyPem) {
    this.samlConfig.idpPublicKeyPem = publicKeyPem;
  }

  /**
   * Helper to build and sign a SAML 2.0 XML Assertion (RSA-SHA256) for testing / IdP integration.
   */
  static createSignedSamlAssertion({ issuer, nameId, groups = [], notOnOrAfterIso, privateKeyPem }) {
    const expiry = notOnOrAfterIso || new Date(Date.now() + 5 * 60 * 1000).toISOString();
    const groupXml = groups.map((g) => `<AttributeValue>${g}</AttributeValue>`).join('');
    const assertionXml = `<Assertion Issuer="${issuer}" NotOnOrAfter="${expiry}"><Subject><NameID>${nameId}</NameID></Subject><AttributeStatement><Attribute Name="groups">${groupXml}</Attribute></AttributeStatement></Assertion>`;
    const sig = crypto
      .sign('RSA-SHA256', Buffer.from(assertionXml, 'utf8'), crypto.createPrivateKey(privateKeyPem))
      .toString('base64');
    return Buffer.from(
      `<Response>${assertionXml}<SignatureValue>${sig}</SignatureValue></Response>`,
      'utf8'
    ).toString('base64');
  }

  /**
   * Consume a Base64-encoded SAMLResponse, verify signature & expiry, and mint a Zero-Trust session.
   */
  consumeSamlResponse({ samlResponseBase64, clientIp, deviceFingerprint }) {
    if (!this.samlConfig.idpPublicKeyPem) {
      return { ok: false, error: 'SAML_IDP_KEY_NOT_CONFIGURED' };
    }
    let xml;
    try {
      xml = Buffer.from(samlResponseBase64, 'base64').toString('utf8');
    } catch {
      return { ok: false, error: 'INVALID_SAML_BASE64' };
    }

    const allAssertions = xml.match(/<Assertion[\s\S]*?<\/Assertion>/g) || [];
    const sigMatch = xml.match(/<SignatureValue>([^<]+)<\/SignatureValue>/);
    if (allAssertions.length === 0 || !sigMatch) {
      return { ok: false, error: 'MALFORMED_SAML_RESPONSE' };
    }
    if (allAssertions.length > 1) {
      return { ok: false, error: 'SAML_XSW_MULTIPLE_ASSERTIONS' };
    }

    const assertionXml = allAssertions[0];
    const sigBuf = Buffer.from(sigMatch[1].trim(), 'base64');
    const validSig = crypto.verify(
      'RSA-SHA256',
      Buffer.from(assertionXml, 'utf8'),
      crypto.createPublicKey(this.samlConfig.idpPublicKeyPem),
      sigBuf
    );
    if (!validSig) return { ok: false, error: 'INVALID_SAML_SIGNATURE' };

    const issuer = (assertionXml.match(/Issuer="([^"]+)"/) || [])[1];
    const notBefore = (assertionXml.match(/NotBefore="([^"]+)"/) || [])[1];
    const notOnOrAfter = (assertionXml.match(/NotOnOrAfter="([^"]+)"/) || [])[1];
    const nameId = (assertionXml.match(/<NameID>([^<]+)<\/NameID>/) || [])[1];
    const groups = [];
    const attrTagIdx = assertionXml.indexOf('Name="groups"');
    if (attrTagIdx !== -1) {
      const attrEnd = assertionXml.indexOf('</Attribute>', attrTagIdx);
      if (attrEnd !== -1) {
        const block = assertionXml.slice(attrTagIdx, attrEnd);
        for (const m of block.matchAll(/<AttributeValue>([^<]+)<\/AttributeValue>/g)) {
          groups.push(m[1]);
        }
      }
    }

    if (issuer !== this.samlConfig.idpIssuer) return { ok: false, error: 'SAML_ISSUER_MISMATCH' };
    if (notBefore) {
      const notBeforeMs = Date.parse(notBefore);
      if (Number.isNaN(notBeforeMs) || Date.now() < notBeforeMs) {
        return { ok: false, error: 'SAML_ASSERTION_NOT_YET_VALID' };
      }
    }
    const expiresAtMs = notOnOrAfter ? Date.parse(notOnOrAfter) : Number.NaN;
    if (!notOnOrAfter || Number.isNaN(expiresAtMs) || Date.now() > expiresAtMs) {
      return { ok: false, error: 'SAML_ASSERTION_EXPIRED' };
    }
    if (!nameId) return { ok: false, error: 'SAML_MISSING_NAMEID' };

    // Prevent SAML assertion replay within its validity window
    const nowMs = Date.now();
    for (const [k, exp] of this.consumedAssertions.entries()) {
      if (nowMs > exp) this.consumedAssertions.delete(k);
    }
    const assertionHash = crypto.createHash('sha256').update(assertionXml, 'utf8').digest('hex');
    if (this.consumedAssertions.has(assertionHash)) {
      return { ok: false, error: 'SAML_ASSERTION_REPLAY' };
    }
    this.consumedAssertions.set(assertionHash, expiresAtMs);

    let mappedRole = null;
    for (const g of groups) {
      if (this.samlConfig.groupRoleMap[g]) {
        mappedRole = this.samlConfig.groupRoleMap[g];
        break;
      }
    }
    if (!mappedRole) return { ok: false, error: 'SAML_NO_MAPPED_ROLE' };

    const identityId = `saml:${nameId}`;
    if (this.ca.frozenIdentities.has(identityId)) return { ok: false, error: 'IDENTITY_FROZEN' };

    const vendorScope = mappedRole === 'vendor' ? 'vendor-api' : null;
    if (!this.ca.identities.has(identityId)) {
      const kp = SovereignIdentityAuthority.generateClientKeyPair();
      this.ca.registerIdentity({
        id: identityId,
        name: nameId,
        role: mappedRole,
        vendorScope,
        publicKeyPem: kp.publicKeyPem,
      });
    } else {
      const existing = this.ca.identities.get(identityId);
      existing.role = mappedRole;
      existing.vendorScope = vendorScope;
      if (this.ca.store) this.ca.store.saveIdentity(existing);
    }

    const identity = this.ca.identities.get(identityId);
    const minted = this.ca._mintSession(identity, { clientIp, deviceFingerprint });

    this.audit.log({
      eventType: 'SAML2_SSO_LOGIN',
      severity: 'info',
      identityId,
      sessionId: minted.session.sessionId,
      outcome: 'AUTHENTICATED',
      details: { issuer, role: mappedRole, groups },
    });

    return minted;
  }
}

/**
 * Pure Node.js LDAP v3 Simple Bind Encoder & Active Directory Direct Adapter.
 */
export class LdapActiveDirectoryAdapter {
  constructor({ config, ca, audit }) {
    this.config = config;
    this.ca = ca;
    this.audit = audit;
    this.consumedAssertions = new Map(); // sha256(assertionXml) -> expiresAtMs
    // Optional local directory mirror / offline fallback for air-gapped testing
    this.localDirectory = new Map(); // dn -> { passwordHash, salt, name, role }
  }

  /**
   * Build a standard RFC 4511 LDAPv3 BindRequest BER packet (Simple Auth).
   */
  static encodeLdapBindRequest(messageId, dn, password) {
    const berLen = (len) => {
      if (len < 0x80) return Buffer.from([len]);
      const bytes = [];
      let n = len;
      while (n > 0) {
        bytes.unshift(n & 0xff);
        n >>= 8;
      }
      return Buffer.from([0x80 | bytes.length, ...bytes]);
    };
    const berTag = (tag, buf) => Buffer.concat([Buffer.from([tag]), berLen(buf.length), buf]);

    const msgIdBuf = berTag(0x02, Buffer.from([messageId & 0x7f]));
    const verBuf = berTag(0x02, Buffer.from([0x03])); // LDAP v3
    const dnBuf = berTag(0x04, Buffer.from(dn, 'utf8'));
    const passBuf = berTag(0x80, Buffer.from(password, 'utf8')); // context-specific [0] simple
    const bindReq = berTag(0x60, Buffer.concat([verBuf, dnBuf, passBuf])); // APPLICATION 0
    return berTag(0x30, Buffer.concat([msgIdBuf, bindReq])); // SEQUENCE
  }

  static _readBerTlv(buf, offset) {
    if (offset + 2 > buf.length) return null;
    const tag = buf[offset];
    let pos = offset + 1;
    const firstLen = buf[pos++];
    let length = 0;
    if ((firstLen & 0x80) === 0) {
      length = firstLen;
    } else {
      const numBytes = firstLen & 0x7f;
      if (numBytes === 0 || numBytes > 4 || pos + numBytes > buf.length) return null;
      for (let i = 0; i < numBytes; i++) {
        length = (length << 8) | buf[pos++];
      }
    }
    if (length < 0 || pos + length > buf.length) return null;
    return { tag, valueStart: pos, valueEnd: pos + length, nextOffset: pos + length };
  }

  /**
   * Validate an RFC 4511 LDAPMessage BindResponse BER packet:
   * SEQUENCE (0x30) -> MessageID INTEGER (0x02) -> BindResponse (0x61) -> resultCode ENUMERATED (0x0a 0x01 0x00).
   */
  static isValidLdapBindSuccess(resp) {
    if (!Buffer.isBuffer(resp) || resp.length < 7) return false;
    const seq = LdapActiveDirectoryAdapter._readBerTlv(resp, 0);
    if (!seq || seq.tag !== 0x30) return false;
    const msgId = LdapActiveDirectoryAdapter._readBerTlv(resp, seq.valueStart);
    if (!msgId || msgId.tag !== 0x02 || msgId.nextOffset >= seq.valueEnd) return false;
    const bindResp = LdapActiveDirectoryAdapter._readBerTlv(resp, msgId.nextOffset);
    if (!bindResp || bindResp.tag !== 0x61 || bindResp.nextOffset > seq.valueEnd) return false;
    const resultCode = LdapActiveDirectoryAdapter._readBerTlv(resp, bindResp.valueStart);
    if (!resultCode || resultCode.tag !== 0x0a) return false;
    return resultCode.valueEnd - resultCode.valueStart === 1 && resp[resultCode.valueStart] === 0x00;
  }

  registerLocalDirectoryUser({ dn, password, name, role }) {
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(password, salt, 32).toString('hex');
    this.localDirectory.set(dn.toLowerCase(), { dn, salt, hash, name, role });
  }

  /**
   * Authenticate against a live LDAP server (if host/port provided) or local sovereign directory mirror.
   */
  async authenticate({ dn, password, ldapHost = null, ldapPort = 389, clientIp, deviceFingerprint }) {
    if (!dn || !password) return { ok: false, error: 'LDAP_CREDENTIALS_REQUIRED' };

    let userMeta = null;

    if (ldapHost) {
      // Live RFC 4511 LDAP v3 Simple Bind over TCP
      const bindPacket = LdapActiveDirectoryAdapter.encodeLdapBindRequest(1, dn, password);
      const bindOk = await new Promise((resolve) => {
        const sock = net.createConnection({ host: ldapHost, port: ldapPort }, () => {
          sock.write(bindPacket);
        });
        sock.setTimeout(3000, () => {
          sock.destroy();
          resolve(false);
        });
        sock.on('data', (resp) => {
          // Validate ASN.1 BER SEQUENCE (0x30) -> BindResponse (0x61) -> resultCode ENUMERATED (0x0a 0x01 0x00)
          const ok = LdapActiveDirectoryAdapter.isValidLdapBindSuccess(resp);
          sock.end();
          resolve(ok);
        });
        sock.on('error', () => resolve(false));
      });
      if (!bindOk) return { ok: false, error: 'LDAP_BIND_FAILED' };
      userMeta = { name: dn, role: 'operator' };
    } else {
      const rec = this.localDirectory.get(dn.toLowerCase());
      if (!rec) return { ok: false, error: 'LDAP_USER_NOT_FOUND' };
      const checkHash = crypto.scryptSync(password, rec.salt, 32);
      const storedHash = Buffer.from(rec.hash, 'hex');
      let match = false;
      try {
        match = checkHash.length === storedHash.length && crypto.timingSafeEqual(checkHash, storedHash);
      } finally {
        checkHash.fill(0);
        storedHash.fill(0);
      }
      if (!match) {
        return { ok: false, error: 'LDAP_INVALID_PASSWORD' };
      }
      userMeta = { name: rec.name, role: rec.role };
    }

    const identityId = `ldap:${dn.toLowerCase()}`;
    if (this.ca.frozenIdentities.has(identityId)) return { ok: false, error: 'IDENTITY_FROZEN' };

    const vendorScope = userMeta.role === 'vendor' ? 'vendor-api' : null;
    if (!this.ca.identities.has(identityId)) {
      const kp = SovereignIdentityAuthority.generateClientKeyPair();
      this.ca.registerIdentity({
        id: identityId,
        name: userMeta.name,
        role: userMeta.role,
        vendorScope,
        publicKeyPem: kp.publicKeyPem,
      });
    } else {
      const existing = this.ca.identities.get(identityId);
      existing.role = userMeta.role;
      existing.vendorScope = vendorScope;
      if (this.ca.store) this.ca.store.saveIdentity(existing);
    }

    const identity = this.ca.identities.get(identityId);
    const minted = this.ca._mintSession(identity, { clientIp, deviceFingerprint });

    this.audit.log({
      eventType: 'LDAP_AD_LOGIN',
      severity: 'info',
      identityId,
      sessionId: minted.session.sessionId,
      outcome: 'AUTHENTICATED',
      details: { dn, role: userMeta.role },
    });

    return minted;
  }
}

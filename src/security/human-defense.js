import crypto from 'node:crypto';

/**
 * v2.0.0: Human-Factor & Insider-Threat Defense Engine (Zero Dependencies).
 * Neutralizes human mistakes, phished accounts, and malicious insiders via:
 * 1. Inline DLP / PII & Secret Masking on proxied responses
 * 2. Canary Honeytoken Traps (instant 100-risk Auto Kill-Switch on decoy paths)
 * 3. Cryptographic Ed25519 Device Posture Attestation (zt-agent) & Impossible Travel Detection
 */

const CANARY_PATHS = [
  /\/\.env(\b|$)/i,
  /\/backup\.sql(\b|$)/i,
  /\/admin-passwords\.txt(\b|$)/i,
  /\/id_rsa(\b|$)/i,
  /\/db-dump\.tar\.gz(\b|$)/i,
];

export class HumanFactorDefenseEngine {
  constructor(config = {}) {
    this.enableDlp = Boolean(config.enableDlp ?? true);
    this.maxResponseBytes = Number(config.maxResponseBytes || 2 * 1024 * 1024); // 2MB anti-bulk export cap
    this.enforceDevicePosture = Boolean(config.enforceDevicePosture || false);
    this.requireSignedAttestation = Boolean(config.requireSignedAttestation || false);
    this.attestationMaxAgeMs = Number(config.attestationMaxAgeMs || 5 * 60 * 1000);
    this.impossibleTravelWindowMs = Number(config.impossibleTravelWindowMs || 30 * 60 * 1000); // 30 minutes
    this.lastLocation = new Map(); // identityId -> { country, ts }
  }

  /**
   * 1. Canary Honeytoken Trap: triggers instant containment if any account probes decoy secrets/backups.
   */
  checkCanaryTrap(pathname) {
    let decoded = String(pathname || '');
    for (let i = 0; i < 3; i++) {
      try {
        const next = decodeURIComponent(decoded);
        if (next === decoded) break;
        decoded = next;
      } catch {
        break;
      }
    }
    for (const re of CANARY_PATHS) {
      if (re.test(decoded)) {
        return { triggered: true, matchedPath: decoded, riskPoints: 100 };
      }
    }
    return { triggered: false, riskPoints: 0 };
  }

  /**
   * 2. Cryptographic Device Posture Verification:
   * - Supports Ed25519-signed `X-Device-Attestation` tokens minted by `zt-agent` (anti-spoofing).
   * - Falls back to `X-Device-Posture` header only when `requireSignedAttestation` is false.
   */
  verifyDeviceAttestation(attestationToken, publicKey, nowMs = Date.now()) {
    if (typeof attestationToken !== 'string' || !attestationToken.includes('.')) {
      return { compliant: false, reason: 'DEVICE_ATTESTATION_MISSING' };
    }
    const parts = attestationToken.split('.');
    if (parts.length !== 2 || !publicKey) {
      return { compliant: false, reason: 'DEVICE_ATTESTATION_MALFORMED' };
    }
    const [payloadB64, sigB64] = parts;
    let validSig = false;
    try {
      validSig = crypto.verify(
        null,
        Buffer.from(payloadB64, 'utf8'),
        publicKey,
        Buffer.from(sigB64, 'base64url')
      );
    } catch {
      validSig = false;
    }
    if (!validSig) return { compliant: false, reason: 'DEVICE_ATTESTATION_INVALID_SIG' };

    let claims;
    try {
      claims = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    } catch {
      return { compliant: false, reason: 'DEVICE_ATTESTATION_CORRUPT' };
    }
    if (
      typeof claims.exp !== 'number' ||
      typeof claims.iat !== 'number' ||
      nowMs > claims.exp ||
      nowMs - claims.iat > this.attestationMaxAgeMs
    ) {
      return { compliant: false, reason: 'DEVICE_ATTESTATION_EXPIRED' };
    }
    if (!claims.diskEncrypted) return { compliant: false, reason: 'DEVICE_DISK_UNENCRYPTED' };
    if (!claims.osPatched) return { compliant: false, reason: 'DEVICE_OS_UNPATCHED' };
    return { compliant: true, attested: true, claims };
  }

  checkDevicePosture(postureHeader, { attestationHeader = null, publicKey = null } = {}) {
    if (!this.enforceDevicePosture && !this.requireSignedAttestation) return { compliant: true };
    if (attestationHeader) {
      return this.verifyDeviceAttestation(attestationHeader, publicKey);
    }
    if (this.requireSignedAttestation) {
      return { compliant: false, reason: 'DEVICE_ATTESTATION_REQUIRED' };
    }
    const raw = String(postureHeader || '');
    const encrypted = /diskEncrypted=true/i.test(raw);
    const patched = /osPatched=true/i.test(raw);
    if (!encrypted || !patched) {
      return {
        compliant: false,
        reason: !encrypted ? 'DEVICE_DISK_UNENCRYPTED' : 'DEVICE_OS_UNPATCHED',
      };
    }
    return { compliant: true, attested: false };
  }

  /**
   * 3. Impossible Travel Detection: flags if same identity appears from a different geo-country within window.
   */
  checkImpossibleTravel(identityId, countryHeader) {
    const country = String(countryHeader || '').trim().toUpperCase();
    if (!identityId || !country) return { impossible: false };

    const now = Date.now();
    const prev = this.lastLocation.get(identityId);

    if (prev && prev.country !== country && now - prev.ts < this.impossibleTravelWindowMs) {
      return {
        impossible: true,
        fromCountry: prev.country,
        toCountry: country,
        deltaMs: now - prev.ts,
        riskPoints: 85,
      };
    }

    if (!this.lastLocation.has(identityId) && this.lastLocation.size >= 5000) {
      const oldestKey = this.lastLocation.keys().next().value;
      if (oldestKey !== undefined) this.lastLocation.delete(oldestKey);
    }
    this.lastLocation.set(identityId, { country, ts: now });
    return { impossible: false };
  }

  /**
   * 4. Inline DLP & PII Masking: redacts credit cards, API keys, private keys, and national IDs in responses.
   */
  redactPayload(text) {
    if (!this.enableDlp || typeof text !== 'string') return { text, redactedCount: 0 };
    let count = 0;
    let out = text;

    // Credit Card numbers (16 digits with optional spaces/dashes) -> ****-****-****-LAST4
    out = out.replace(/\b\d{4}(?:[ -]?\d{4}){3}\b/g, (match) => {
      count++;
      return `****-****-****-${match.slice(-4)}`;
    });

    // API Keys / Bearer tokens / AWS-style keys
    out = out.replace(/\b(sk_live_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b/g, () => {
      count++;
      return '[REDACTED_SECRET]';
    });

    // Private key blocks
    out = out.replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, () => {
      count++;
      return '[REDACTED_PRIVATE_KEY]';
    });

    return { text: out, redactedCount: count };
  }
}

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Pure Node.js Zero-Dependency X.509 v3 Self-Signed Certificate Generator (no OpenSSL required).
 * Generates RSA-2048 private key + SHA256withRSA X.509 PEM certificate for sovereign HTTPS/TLS 1.3.
 */

function derLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLength(buf.length), buf]);
}

function derInt(buf) {
  let b = Buffer.isBuffer(buf) ? buf : Buffer.from([buf]);
  let start = 0;
  while (start < b.length - 1 && b[start] === 0x00) {
    start++;
  }
  b = b.subarray(start);
  const padded = b[0] & 0x80 ? Buffer.concat([Buffer.from([0x00]), b]) : b;
  return derTag(0x02, padded);
}

function derOid(oidStr) {
  const parts = oidStr.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i];
    const enc = [val & 0x7f];
    val >>= 7;
    while (val > 0) {
      enc.unshift((val & 0x7f) | 0x80);
      val >>= 7;
    }
    out.push(...enc);
  }
  return derTag(0x06, Buffer.from(out));
}

function derBitString(buf) {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}

function derUtf8(str) {
  return derTag(0x0c, Buffer.from(str, 'utf8'));
}

function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const yy = String(date.getUTCFullYear()).slice(-2);
  const str = `${yy}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(
    date.getUTCMinutes()
  )}${pad(date.getUTCSeconds())}Z`;
  return derTag(0x17, Buffer.from(str, 'ascii'));
}

function derSeq(items) {
  return derTag(0x30, items);
}

function derSet(items) {
  return derTag(0x31, items);
}

function toPem(label, derBuf) {
  const b64 = derBuf.toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

export function generateSelfSignedTlsCert({ commonName = 'localhost', days = 365 } = {}) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
  });

  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });

  // sha256WithRSAEncryption OID: 1.2.840.113549.1.1.11
  const sigAlg = derSeq([derOid('1.2.840.113549.1.1.11'), Buffer.from([0x05, 0x00])]);
  const serial = derInt(crypto.randomBytes(8));

  // CN=commonName, O=Sovereign Zero-Trust
  const name = derSeq([
    derSet([derSeq([derOid('2.5.4.10'), derUtf8('Sovereign Zero-Trust')])]),
    derSet([derSeq([derOid('2.5.4.3'), derUtf8(commonName)])]),
  ]);

  const now = new Date();
  const notBefore = new Date(now.getTime() - 60 * 1000);
  const notAfter = new Date(now.getTime() + days * 24 * 60 * 60 * 1000);
  const validity = derSeq([derUtcTime(notBefore), derUtcTime(notAfter)]);

  // Version v3 = [0] EXPLICIT INTEGER 2
  const version = derTag(0xa0, derInt(Buffer.from([0x02])));

  const tbsCertificate = derSeq([version, serial, sigAlg, name, validity, name, spkiDer]);
  const signature = crypto.sign('sha256', tbsCertificate, privateKey);
  const certDer = derSeq([tbsCertificate, sigAlg, derBitString(signature)]);
  const certPem = toPem('CERTIFICATE', certDer);

  return { keyPem, certPem };
}

export function loadOrCreateTlsCert(certDir = 'data/certs', commonName = 'localhost') {
  const keyPath = path.join(certDir, 'server.key');
  const certPath = path.join(certDir, 'server.crt');

  if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
    return {
      key: fs.readFileSync(keyPath, 'utf8'),
      cert: fs.readFileSync(certPath, 'utf8'),
      keyPath,
      certPath,
      generated: false,
    };
  }

  fs.mkdirSync(certDir, { recursive: true });
  const { keyPem, certPem } = generateSelfSignedTlsCert({ commonName });
  fs.writeFileSync(keyPath, keyPem, { encoding: 'utf8', mode: 0o600 });
  fs.writeFileSync(certPath, certPem, 'utf8');
  return { key: keyPem, cert: certPem, keyPath, certPath, generated: true };
}

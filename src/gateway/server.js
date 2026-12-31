import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_CONFIG } from '../config.js';
import { SovereignIdentityAuthority } from '../crypto/ca.js';
import { loadOrCreateTlsCert } from '../crypto/tls.js';
import { PolicyEngine } from '../policy/engine.js';
import { VirtualPatchingWaf } from '../security/waf.js';
import { AnomalyAndKillSwitchEngine } from '../security/anomaly.js';
import { KubernetesApiGuard } from '../security/k8s-guard.js';
import { ThreatIntelEngine } from '../security/threat-intel.js';
import { RealTimeAlertNotifier } from '../security/notifier.js';
import { HumanFactorDefenseEngine } from '../security/human-defense.js';
import { TamperEvidentAuditLogger } from '../audit/logger.js';
import { SovereignStore } from '../storage/db.js';
import { PostgresSovereignStore } from '../storage/pg-store.js';
import { ZeroTrustTcpProxyManager } from '../proxy/tcp-proxy.js';
import { OidcFederationAdapter } from '../auth/oidc.js';
import { Saml2FederationAdapter, LdapActiveDirectoryAdapter } from '../auth/saml-ldap.js';
import { SovereignHsmVault } from '../crypto/hsm.js';
import { MultiNodeKillSwitchBus } from '../storage/ha-adapter.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DASHBOARD_HTML_PATH = path.join(__dirname, '..', 'dashboard', 'index.html');

function readBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const contentLength = Number(req.headers['content-length'] || 0);
    if (contentLength > maxBytes) {
      req.resume();
      reject(new Error('PAYLOAD_TOO_LARGE'));
      return;
    }
    const chunks = [];
    let total = 0;
    let tooLarge = false;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        return;
      }
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', reject);
  });
}

function sendJson(res, statusCode, data) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  });
  res.end(JSON.stringify(data));
}

function getClientIp(req) {
  return (req.headers['x-real-ip'] || req.socket.remoteAddress || '127.0.0.1').replace(/^::ffff:/, '');
}

function getDeviceFingerprint(req) {
  return String(req.headers['x-device-fingerprint'] || req.headers['user-agent'] || 'unknown-device');
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = Object.create(null);
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const key = part.slice(0, idx).trim();
      if (!key || key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
      const rawVal = part.slice(idx + 1).trim();
      try {
        out[key] = decodeURIComponent(rawVal);
      } catch {
        out[key] = rawVal;
      }
    }
  }
  return out;
}

function safeJsonParse(rawBody) {
  try {
    const parsed = JSON.parse(rawBody || '{}');
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, error: 'INVALID_JSON' };
    }
    return { ok: true, data: parsed };
  } catch {
    return { ok: false, error: 'INVALID_JSON' };
  }
}

/**
 * Sovereign Zero-Trust Gateway & Control Plane (Phases 1–4 integrated).
 */
export function createZeroTrustGateway(customConfig = {}) {
  const config = {
    ...DEFAULT_CONFIG,
    ...customConfig,
    services: { ...(customConfig.services || DEFAULT_CONFIG.services) },
  };
  const pgUrl = config.pgUrl || process.env.ZT_PG_URL || null;
  const store =
    config.storeOverride ||
    (pgUrl
      ? new PostgresSovereignStore(pgUrl)
      : config.dbPath === null
        ? null
        : new SovereignStore(config.dbPath || ':memory:'));
  if (store) {
    for (const svc of store.loadServices()) {
      config.services[svc.id] = svc;
    }
  }
  const audit = new TamperEvidentAuditLogger(config.auditLogPath, store);
  const hsm = new SovereignHsmVault({
    vaultPath: config.hsmVaultPath || (config.caKeyPath ? `${config.caKeyPath}.hsm.json` : null),
    passphrase: config.adminApiKey,
  });
  const ca = new SovereignIdentityAuthority(config, store, hsm);
  const policy = new PolicyEngine(config, store);
  const waf = new VirtualPatchingWaf(config);
  const k8sGuard = new KubernetesApiGuard();
  const threatIntel = new ThreatIntelEngine();
  const humanDefense = new HumanFactorDefenseEngine(config);
  const notifier = new RealTimeAlertNotifier({ webhookUrl: config.alertWebhookUrl });
  const tcpProxy = new ZeroTrustTcpProxyManager({ audit, store });
  const haBus = new MultiNodeKillSwitchBus({
    redisHost: config.redisHost || null,
    redisPort: config.redisPort || 6379,
  });
  const anomaly = new AnomalyAndKillSwitchEngine({
    config,
    ca,
    policy,
    audit,
    store,
    notifier,
    onKillSwitch: async ({ identityId, sessionId, reason }) => {
      if (identityId) {
        tcpProxy.killTunnelsForIdentity(identityId, reason);
        await haBus.broadcastKillSwitch({ type: 'FREEZE_IDENTITY', identityId, sessionId, reason });
      }
    },
  });
  const oidc = new OidcFederationAdapter({ config, ca, audit });
  const saml = new Saml2FederationAdapter({ config, ca, audit });
  const ldap = new LdapActiveDirectoryAdapter({ config, ca, audit });
  const adminSessions = new Map(); // cookieId -> { csrfToken, expiresAt }

  function constantTimeEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length === 0 || b.length === 0) return false;
    const da = crypto.createHash('sha256').update(a, 'utf8').digest();
    const db = crypto.createHash('sha256').update(b, 'utf8').digest();
    try {
      return crypto.timingSafeEqual(da, db);
    } finally {
      da.fill(0);
      db.fill(0);
    }
  }

  function isAdminAuthorized(req) {
    const apiKey = req.headers['x-admin-key'];
    if (apiKey && constantTimeEqual(String(apiKey), String(config.adminApiKey))) return true;

    const cookies = parseCookies(req);
    const sid = cookies.zt_admin_sid;
    if (!sid) return false;
    const sess = adminSessions.get(sid);
    if (!sess || Date.now() > sess.expiresAt) {
      adminSessions.delete(sid);
      return false;
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      const csrf = req.headers['x-csrf-token'];
      if (!csrf || !constantTimeEqual(String(csrf), String(sess.csrfToken))) return false;
    }
    return true;
  }

  function sanitizeProxyHeaders(rawHeaders, extra = {}) {
    const out = {};
    for (const [k, v] of Object.entries(rawHeaders || {})) {
      const lower = k.toLowerCase();
      if (lower === 'transfer-encoding' || lower === 'connection') continue;
      if (lower === 'location') {
        const loc = String(v || '');
        // Prevent open redirects via untrusted upstream Location headers
        if (loc.startsWith('/') && !loc.startsWith('//') && !loc.includes('\\')) {
          out[lower] = loc;
        }
        continue;
      }
      out[lower] = v;
    }
    return {
      ...out,
      'x-content-type-options': 'nosniff',
      'x-protected-by': 'Sovereign-Zero-Trust-Gateway',
      ...extra,
    };
  }

  function proxyToUpstream(req, res, { service, identity, rawBody }) {
    const registeredService = Object.values(config.services).find((s) => s.id === service.id);
    if (!registeredService) {
      sendJson(res, 404, { ok: false, error: 'UNKNOWN_SERVICE' });
      return;
    }
    const upstreamUrl = new URL(registeredService.target);
    if (
      (upstreamUrl.protocol !== 'http:' && upstreamUrl.protocol !== 'https:') ||
      upstreamUrl.hostname.startsWith('169.254.') ||
      upstreamUrl.hostname === 'metadata.google.internal'
    ) {
      sendJson(res, 403, { ok: false, error: 'UPSTREAM_HOST_BLOCKED' });
      return;
    }
    const strippedPath = req.url.slice(registeredService.prefix.length) || '/';
    const assertion = ca.signInternalAssertion(identity, registeredService.id);
    const isHttps = upstreamUrl.protocol === 'https:';
    const transport = isHttps ? https : http;

    const upstreamHeaders = {
      ...req.headers,
      host: upstreamUrl.host,
      'x-zt-identity': identity.sub,
      'x-zt-role': identity.role,
      'x-zt-session': identity.sid,
      'x-zt-cert-serial': identity.certSerial,
      'x-zt-assertion': assertion,
    };
    delete upstreamHeaders.authorization;
    if (humanDefense.enableDlp) {
      upstreamHeaders['accept-encoding'] = 'identity';
    }

    const proxyReq = transport.request(
      {
        hostname: upstreamUrl.hostname,
        port: upstreamUrl.port || (isHttps ? 443 : 80),
        path: strippedPath,
        method: req.method,
        headers: upstreamHeaders,
      },
      (proxyRes) => {
        const contentType = String(proxyRes.headers['content-type'] || '');
        const isTextOrJson = /json|text|xml|javascript/i.test(contentType);

        if (humanDefense.enableDlp && isTextOrJson) {
          const chunks = [];
          let totalBytes = 0;
          let overflowed = false;
          proxyRes.on('data', (c) => {
            if (overflowed) return;
            totalBytes += c.length;
            if (totalBytes > humanDefense.maxResponseBytes) {
              overflowed = true;
              chunks.length = 0;
              proxyRes.destroy();
              audit.log({
                eventType: 'DLP_BULK_EXFILTRATION_BLOCKED',
                severity: 'critical',
                identityId: identity.sub,
                sessionId: identity.sid,
                serviceId: service.id,
                outcome: 'BLOCKED',
                details: { totalBytes, cap: humanDefense.maxResponseBytes },
              });
              if (!res.headersSent) {
                sendJson(res, 403, { ok: false, error: 'DLP_BULK_EXPORT_BLOCKED' });
              }
              return;
            }
            chunks.push(c);
          });
          proxyRes.on('end', () => {
            if (overflowed) return;
            const rawText = Buffer.concat(chunks).toString('utf8');
            const { text: cleanText, redactedCount } = humanDefense.redactPayload(rawText);
            if (redactedCount > 0) {
              audit.log({
                eventType: 'DLP_PII_MASKED',
                severity: 'medium',
                identityId: identity.sub,
                sessionId: identity.sid,
                serviceId: service.id,
                outcome: 'REDACTED',
                details: { redactedCount },
              });
            }
            const outBuf = Buffer.from(cleanText, 'utf8');
            const extraHeaders = { 'content-length': outBuf.length };
            if (redactedCount > 0) extraHeaders['x-zt-dlp-redacted'] = String(redactedCount);
            const headers = sanitizeProxyHeaders(proxyRes.headers, extraHeaders);
            if (!res.headersSent) {
              res.writeHead(proxyRes.statusCode || 502, headers);
              res.end(outBuf);
            }
          });
          return;
        }

        const declaredLength = Number(proxyRes.headers['content-length'] || 0);
        if (declaredLength > humanDefense.maxResponseBytes) {
          proxyRes.destroy();
          audit.log({
            eventType: 'DLP_BULK_EXFILTRATION_BLOCKED',
            severity: 'critical',
            identityId: identity.sub,
            sessionId: identity.sid,
            serviceId: service.id,
            outcome: 'BLOCKED',
            details: { totalBytes: declaredLength, cap: humanDefense.maxResponseBytes },
          });
          if (!res.headersSent) {
            sendJson(res, 403, { ok: false, error: 'DLP_BULK_EXPORT_BLOCKED' });
          }
          return;
        }

        const safeStreamHeaders = sanitizeProxyHeaders(proxyRes.headers, {
          'content-type': isTextOrJson ? 'application/json; charset=utf-8' : 'application/octet-stream',
          'content-security-policy': "default-src 'none'; sandbox",
        });
        res.writeHead(proxyRes.statusCode || 502, safeStreamHeaders);
        let streamedBytes = 0;
        const streamChunks = [];
        proxyRes.on('data', (chunk) => {
          streamedBytes += chunk.length;
          if (streamedBytes > humanDefense.maxResponseBytes) {
            proxyRes.destroy();
            streamChunks.length = 0;
            audit.log({
              eventType: 'DLP_BULK_EXFILTRATION_BLOCKED',
              severity: 'critical',
              identityId: identity.sub,
              sessionId: identity.sid,
              serviceId: service.id,
              outcome: 'BLOCKED',
              details: { totalBytes: streamedBytes, cap: humanDefense.maxResponseBytes },
            });
            res.destroy();
            return;
          }
          streamChunks.push(Buffer.from(chunk));
        });
        proxyRes.on('end', () => {
          if (!res.writableEnded) res.end(Buffer.concat(streamChunks));
        });
      }
    );

    proxyReq.on('error', (err) => {
      audit.log({
        eventType: 'UPSTREAM_ERROR',
        severity: 'medium',
        identityId: identity.sub,
        sessionId: identity.sid,
        serviceId: service.id,
        outcome: 'ERROR',
        details: { error: err.message },
      });
      if (!res.headersSent) {
        sendJson(res, 502, { ok: false, error: 'UPSTREAM_UNREACHABLE' });
      }
    });

    if (rawBody) proxyReq.write(rawBody);
    proxyReq.end();
  }

  const isolateAdminPlane = Boolean(config.isolateAdminPlane || process.env.ZT_ADMIN_PORT);

  const createRequestHandler = (plane) => async (req, res) => {
    try {
      let url;
      try {
        url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      } catch {
        sendJson(res, 400, { ok: false, error: 'INVALID_REQUEST_URL' });
        return;
      }
      const pathname = url.pathname;
      const clientIp = getClientIp(req);
      const deviceFingerprint = getDeviceFingerprint(req);

    // 0. Threat Intelligence IP IoC Pre-Filter (blocks known malicious IPs before auth)
    const ipThreat = threatIntel.checkIp(clientIp);
    if (ipThreat.blocked) {
      audit.log({
        eventType: 'THREAT_INTEL_IP_BLOCKED',
        severity: 'critical',
        outcome: 'BLOCKED',
        details: { clientIp, source: ipThreat.source, pathname },
      });
      sendJson(res, 403, { ok: false, error: 'THREAT_INTEL_IP_BLOCKED', source: ipThreat.source });
      return;
    }

    let rawBody = '';
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      try {
        rawBody = await readBody(req);
      } catch {
        sendJson(res, 413, { ok: false, error: 'PAYLOAD_TOO_LARGE' });
        return;
      }
    }

    // ------------------------------------------------------------------
    // 0. Health / Readiness Probe (Docker HEALTHCHECK & Kubernetes probes — zero sensitive metadata)
    // ------------------------------------------------------------------
    if (req.method === 'GET' && pathname === '/health') {
      sendJson(res, 200, { ok: true, status: 'healthy', service: 'sovereign-zero-trust-gateway' });
      return;
    }

    // ------------------------------------------------------------------
    // 1. Admin Dashboard UI (Phase 4) — blocked on public plane if isolateAdminPlane is enabled
    // ------------------------------------------------------------------
    if (req.method === 'GET' && (pathname === '/' || pathname === '/dashboard')) {
      if (isolateAdminPlane && plane === 'public') {
        sendJson(res, 403, { ok: false, error: 'MANAGEMENT_PLANE_ISOLATED' });
        return;
      }
      try {
        const html = fs.readFileSync(DASHBOARD_HTML_PATH, 'utf8');
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
          'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
          'Permissions-Policy': 'geolocation=(), camera=(), microphone=()',
          'Cross-Origin-Opener-Policy': 'same-origin',
          'Cross-Origin-Resource-Policy': 'same-origin',
          'Cache-Control': 'no-store',
        });
        res.end(html);
      } catch {
        sendJson(res, 500, { ok: false, error: 'DASHBOARD_NOT_FOUND' });
      }
      return;
    }

    // ------------------------------------------------------------------
    // 2. Phishing-Resistant Cryptographic Authentication (Phase 1)
    // ------------------------------------------------------------------
    if (req.method === 'POST' && pathname === '/auth/challenge') {
      let body;
      try {
        body = JSON.parse(rawBody || '{}');
      } catch {
        sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
        return;
      }
      const result = ca.createChallenge(body.identityId);
      audit.log({
        eventType: 'AUTH_CHALLENGE',
        severity: result.ok ? 'info' : 'medium',
        identityId: body.identityId || null,
        outcome: result.ok ? 'ISSUED' : result.error,
        details: { clientIp },
      });
      sendJson(res, result.ok ? 200 : 403, result);
      return;
    }

    if (req.method === 'POST' && pathname === '/auth/verify') {
      let body;
      try {
        body = JSON.parse(rawBody || '{}');
      } catch {
        sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
        return;
      }
      const result = ca.verifyChallengeAndIssueSession({
        identityId: body.identityId,
        nonce: body.nonce,
        signatureBase64: body.signatureBase64,
        clientIp,
        deviceFingerprint,
      });
      audit.log({
        eventType: 'AUTH_VERIFY',
        severity: result.ok ? 'info' : 'high',
        identityId: body.identityId || null,
        sessionId: result.session?.sessionId || null,
        outcome: result.ok ? 'AUTHENTICATED' : result.error,
        details: { clientIp, deviceFingerprint },
      });
      if (!result.ok && body.identityId) {
        anomaly.recordSignal({
          identityId: body.identityId,
          signalType: 'AUTH_SIGNATURE_FAILURE',
          points: 25,
          severity: 'high',
          details: { error: result.error, clientIp },
        });
      }
      sendJson(res, result.ok ? 200 : 401, result);
      return;
    }

    // 2b. Enterprise OIDC / SSO Token Exchange (Active Directory / Keycloak / Entra ID)
    if (req.method === 'POST' && pathname === '/auth/oidc/exchange') {
      let body;
      try {
        body = JSON.parse(rawBody || '{}');
      } catch {
        sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
        return;
      }
      const result = oidc.exchangeIdToken({
        idToken: body.idToken,
        clientIp,
        deviceFingerprint,
      });
      sendJson(res, result.ok ? 200 : 401, result);
      return;
    }

    // 2b-bis. Enterprise SAML 2.0 ACS Endpoint
    if (req.method === 'POST' && pathname === '/auth/saml/acs') {
      let body;
      try {
        body = JSON.parse(rawBody || '{}');
      } catch {
        sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
        return;
      }
      const result = saml.consumeSamlResponse({
        samlResponseBase64: body.samlResponseBase64,
        clientIp,
        deviceFingerprint,
      });
      sendJson(res, result.ok ? 200 : 401, result);
      return;
    }

    // 2b-ter. Enterprise Direct LDAP / Active Directory Bind Endpoint
    if (req.method === 'POST' && pathname === '/auth/ldap/bind') {
      const parsed = safeJsonParse(rawBody);
      if (!parsed.ok) {
        sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
        return;
      }
      const body = parsed.data;
      let targetLdapHost = config.ldapHost || null;
      let targetLdapPort = config.ldapPort || 389;
      if (body.ldapHost) {
        const requestedHost = String(body.ldapHost).trim();
        const isLoopback = requestedHost === '127.0.0.1' || requestedHost === '::1';
        const matchesConfig = Boolean(config.ldapHost && requestedHost === config.ldapHost);
        if (!isLoopback && !matchesConfig) {
          sendJson(res, 403, { ok: false, error: 'LDAP_HOST_NOT_ALLOWED' });
          return;
        }
        targetLdapHost = requestedHost;
        if (body.ldapPort) targetLdapPort = Number(body.ldapPort) || targetLdapPort;
      }
      const result = await ldap.authenticate({
        dn: body.dn,
        password: body.password,
        ldapHost: targetLdapHost,
        ldapPort: targetLdapPort,
        clientIp,
        deviceFingerprint,
      });
      sendJson(res, result.ok ? 200 : 401, result);
      return;
    }

    // 2c. Browser WebAuthn / Passkey Challenge Options
    if (req.method === 'POST' && pathname === '/auth/webauthn/options') {
      const parsed = safeJsonParse(rawBody);
      if (!parsed.ok) {
        sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
        return;
      }
      const body = parsed.data;
      const ch = ca.createChallenge(body.identityId || 'admin-01');
      if (!ch.ok) {
        sendJson(res, 403, ch);
        return;
      }
      sendJson(res, 200, {
        ok: true,
        challenge: ch.nonce,
        rp: { name: 'Sovereign Zero-Trust Gateway', id: url.hostname },
        timeout: 60000,
        userVerification: 'preferred',
      });
      return;
    }

    if (req.method === 'POST' && pathname === '/auth/webauthn/verify') {
      const parsed = safeJsonParse(rawBody);
      if (!parsed.ok) {
        sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
        return;
      }
      const body = parsed.data;
      const expectedOrigin = config.webauthnOrigin || body.expectedOrigin;
      const result = ca.verifyWebAuthnAssertion({
        identityId: body.identityId,
        clientDataJSONBase64: body.clientDataJSONBase64,
        authenticatorDataBase64: body.authenticatorDataBase64,
        signatureBase64: body.signatureBase64,
        expectedOrigin,
        clientIp,
        deviceFingerprint,
      });
      audit.log({
        eventType: 'WEBAUTHN_VERIFY',
        severity: result.ok ? 'info' : 'high',
        identityId: body.identityId || null,
        sessionId: result.session?.sessionId || null,
        outcome: result.ok ? 'AUTHENTICATED' : result.error,
        details: { clientIp },
      });
      sendJson(res, result.ok ? 200 : 401, result);
      return;
    }

    // ------------------------------------------------------------------
    // 3. Control Plane & Admin APIs (Phases 2, 3, 4)
    // ------------------------------------------------------------------
    if (pathname.startsWith('/api/')) {
      const isOperatorJitReq = req.method === 'POST' && pathname === '/api/jit/request';
      if (isolateAdminPlane && plane === 'public' && !isOperatorJitReq) {
        sendJson(res, 403, { ok: false, error: 'MANAGEMENT_PLANE_ISOLATED' });
        return;
      }
      // Admin Dashboard Login (HttpOnly; SameSite=Strict Cookie + CSRF Token)
      if (req.method === 'POST' && pathname === '/api/admin/login') {
        const parsed = safeJsonParse(rawBody);
        if (!parsed.ok) {
          sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
          return;
        }
        const body = parsed.data;
        if (!body.adminKey || !constantTimeEqual(String(body.adminKey), String(config.adminApiKey))) {
          sendJson(res, 401, { ok: false, error: 'INVALID_ADMIN_KEY' });
          return;
        }
        const now = Date.now();
        for (const [k, s] of adminSessions.entries()) {
          if (now > s.expiresAt) adminSessions.delete(k);
        }
        while (adminSessions.size >= 1000) {
          const oldestKey = adminSessions.keys().next().value;
          if (oldestKey === undefined) break;
          adminSessions.delete(oldestKey);
        }
        const sid = crypto.randomBytes(24).toString('hex');
        const csrfToken = crypto.randomBytes(16).toString('hex');
        adminSessions.set(sid, { csrfToken, expiresAt: now + 60 * 60 * 1000 });
        const secureFlag = config.tls ? '; Secure' : '';
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Set-Cookie': `zt_admin_sid=${sid}; HttpOnly; SameSite=Strict; Path=/${secureFlag}`,
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY',
        });
        res.end(JSON.stringify({ ok: true, csrfToken }));
        return;
      }

      if (req.method === 'POST' && pathname === '/api/admin/logout') {
        const cookies = parseCookies(req);
        if (cookies.zt_admin_sid) adminSessions.delete(cookies.zt_admin_sid);
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Set-Cookie': 'zt_admin_sid=; HttpOnly; SameSite=Strict; Max-Age=0; Path=/',
        });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      // Allow authenticated users to submit JIT requests; admin endpoints require X-Admin-Key or Admin Cookie
      if (req.method === 'POST' && pathname === '/api/jit/request') {
        const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
        const verified = ca.verifySessionToken(token, { clientIp, deviceFingerprint });
        if (!verified.ok) {
          sendJson(res, 401, { ok: false, error: verified.error });
          return;
        }
        let body;
        try {
          body = JSON.parse(rawBody || '{}');
        } catch {
          sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
          return;
        }
        const resJit = policy.requestJitAccess({
          identityId: verified.payload.sub,
          role: verified.payload.role,
          serviceId: body.serviceId,
          durationMinutes: body.durationMinutes,
          justification: body.justification,
        });
        audit.log({
          eventType: 'JIT_REQUEST',
          severity: 'info',
          identityId: verified.payload.sub,
          sessionId: verified.payload.sid,
          serviceId: body.serviceId,
          outcome: resJit.ok ? 'PENDING' : resJit.error,
          details: { durationMinutes: body.durationMinutes, justification: body.justification },
        });
        sendJson(res, resJit.ok ? 201 : 403, resJit);
        return;
      }

      if (!isAdminAuthorized(req)) {
        sendJson(res, 401, { ok: false, error: 'ADMIN_KEY_REQUIRED' });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/overview') {
        sendJson(res, 200, {
          ok: true,
          caFingerprint: ca.caFingerprint,
          services: Object.values(config.services).map((s) => ({
            ...s,
            isolated: policy.frozenServices.has(s.id),
          })),
          identities: Array.from(ca.identities.values()).map((i) => ({
            id: i.id,
            name: i.name,
            role: i.role,
            vendorScope: i.vendorScope,
            registeredAt: i.registeredAt,
            frozen: ca.frozenIdentities.has(i.id),
          })),
          sessions: ca.listSessions(),
          frozenIdentities: ca.listFrozenIdentities(),
          frozenServices: policy.listFrozenServices(),
          jitRequests: policy.listJitRequests(),
          alerts: anomaly.listAlerts(50),
          riskScores: anomaly.listRiskScores(),
          tcpTunnels: tcpProxy.listTunnels(),
          tcpRecordings: tcpProxy.listRecordings(20),
          auditIntegrity: audit.verifyChain(),
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/tcp/tunnel') {
        const parsed = safeJsonParse(rawBody);
        if (!parsed.ok) {
          sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
          return;
        }
        const body = parsed.data;
        if (!body.targetHost || !body.targetPort) {
          sendJson(res, 400, { ok: false, error: 'TARGET_HOST_AND_PORT_REQUIRED' });
          return;
        }
        const tunnel = await tcpProxy.openTunnel({
          identityId: body.identityId || 'admin-01',
          sessionId: body.sessionId || 'admin-session',
          serviceId: body.serviceId || 'ssh-bastion',
          protocol: body.protocol || 'ssh',
          targetHost: body.targetHost,
          targetPort: Number(body.targetPort),
          useTls: Boolean(body.useTls),
          pgSslHandshake: Boolean(body.pgSslHandshake),
          maxDurationMs: body.maxDurationMs || 15 * 60 * 1000,
        });
        sendJson(res, 201, { ok: true, tunnel });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/threat-intel/status') {
        sendJson(res, 200, { ok: true, threatIntel: threatIntel.status() });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/threat-intel/sync') {
        const parsed = safeJsonParse(rawBody);
        if (!parsed.ok) {
          sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
          return;
        }
        const body = parsed.data;
        const status = threatIntel.loadFeed(body);
        audit.log({
          eventType: 'THREAT_INTEL_SYNCED',
          severity: 'info',
          outcome: 'UPDATED',
          details: status,
        });
        sendJson(res, 200, { ok: true, threatIntel: status });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/tcp/close') {
        const parsed = safeJsonParse(rawBody);
        if (!parsed.ok) {
          sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
          return;
        }
        const body = parsed.data;
        const closed = tcpProxy.closeTunnel(body.tunnelId, body.reason || 'manual_close');
        sendJson(res, closed ? 200 : 404, { ok: closed });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/tcp/recordings') {
        sendJson(res, 200, { ok: true, recordings: tcpProxy.listRecordings(50) });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/hsm/status') {
        sendJson(res, 200, { ok: true, hsm: hsm.status() });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/hsm/rotate') {
        const status = hsm.rotateKey();
        audit.log({
          eventType: 'HSM_KEY_ROTATED',
          severity: 'medium',
          outcome: 'ROTATED',
          details: status,
        });
        sendJson(res, 200, { ok: true, hsm: status });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/services') {
        const parsed = safeJsonParse(rawBody);
        if (!parsed.ok) {
          sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
          return;
        }
        const body = parsed.data;
        if (!body.id || !body.prefix || !body.target) {
          sendJson(res, 400, { ok: false, error: 'ID_PREFIX_TARGET_REQUIRED' });
          return;
        }
        const svcId = String(body.id).trim();
        if (!svcId || svcId === '__proto__' || svcId === 'constructor' || svcId === 'prototype') {
          sendJson(res, 400, { ok: false, error: 'INVALID_SERVICE_ID' });
          return;
        }
        let targetUrl;
        try {
          targetUrl = new URL(body.target);
        } catch {
          sendJson(res, 400, { ok: false, error: 'INVALID_SERVICE_TARGET' });
          return;
        }
        if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
          sendJson(res, 400, { ok: false, error: 'INVALID_SERVICE_TARGET_SCHEME' });
          return;
        }
        const svc = {
          id: svcId,
          name: body.name || svcId,
          prefix: String(body.prefix).startsWith('/') ? String(body.prefix) : `/${body.prefix}`,
          target: targetUrl.toString().replace(/\/$/, ''),
          tier: body.tier || 'standard',
          requireJit: Boolean(body.requireJit),
          allowedRoles: Array.isArray(body.allowedRoles) ? body.allowedRoles : ['admin', 'operator'],
        };
        config.services[svc.id] = svc;
        if (store) store.saveService(svc);
        audit.log({
          eventType: 'SERVICE_REGISTERED',
          severity: 'info',
          serviceId: svc.id,
          outcome: 'SAVED',
          details: svc,
        });
        sendJson(res, 201, { ok: true, service: svc });
        return;
      }

      if (req.method === 'DELETE' && pathname === '/api/services') {
        const parsed = safeJsonParse(rawBody);
        if (!parsed.ok) {
          sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
          return;
        }
        const body = parsed.data;
        if (!body.id || !Object.prototype.hasOwnProperty.call(config.services, body.id)) {
          sendJson(res, 404, { ok: false, error: 'SERVICE_NOT_FOUND' });
          return;
        }
        delete config.services[body.id];
        if (store) store.deleteService(body.id);
        audit.log({
          eventType: 'SERVICE_REMOVED',
          severity: 'medium',
          serviceId: body.id,
          outcome: 'REMOVED',
        });
        sendJson(res, 200, { ok: true, removedId: body.id });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/identities') {
        const list = Array.from(ca.identities.values()).map((i) => ({
          id: i.id,
          name: i.name,
          role: i.role,
          vendorScope: i.vendorScope,
          registeredAt: i.registeredAt,
          frozen: ca.frozenIdentities.has(i.id),
        }));
        sendJson(res, 200, { ok: true, identities: list });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/identities') {
        const parsed = safeJsonParse(rawBody);
        if (!parsed.ok) {
          sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
          return;
        }
        const body = parsed.data;
        if (!body.id || !body.role) {
          sendJson(res, 400, { ok: false, error: 'ID_AND_ROLE_REQUIRED' });
          return;
        }
        let generatedPrivateKeyPem = null;
        let publicKeyPem = body.publicKeyPem;
        if (!publicKeyPem) {
          const kp = SovereignIdentityAuthority.generateClientKeyPair();
          publicKeyPem = kp.publicKeyPem;
          generatedPrivateKeyPem = kp.privateKeyPem;
        }
        const registered = ca.registerIdentity({
          id: body.id,
          name: body.name || body.id,
          role: body.role,
          vendorScope: body.vendorScope || null,
          publicKeyPem,
        });
        audit.log({
          eventType: 'IDENTITY_ENROLLED',
          severity: 'info',
          identityId: registered.id,
          outcome: 'ENROLLED',
          details: { role: registered.role, vendorScope: registered.vendorScope },
        });
        sendJson(res, 201, { ok: true, identity: registered, generatedPrivateKeyPem });
        return;
      }

      if (req.method === 'DELETE' && pathname === '/api/identities') {
        const parsed = safeJsonParse(rawBody);
        if (!parsed.ok) {
          sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
          return;
        }
        const body = parsed.data;
        if (!body.id || !ca.identities.has(body.id)) {
          sendJson(res, 404, { ok: false, error: 'IDENTITY_NOT_FOUND' });
          return;
        }
        ca.freezeIdentity(body.id, 'identity_deleted');
        ca.identities.delete(body.id);
        if (store && typeof store.deleteIdentity === 'function') store.deleteIdentity(body.id);
        audit.log({
          eventType: 'IDENTITY_REMOVED',
          severity: 'medium',
          identityId: body.id,
          outcome: 'REMOVED',
        });
        sendJson(res, 200, { ok: true, removedId: body.id });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/jit/decide') {
        const parsed = safeJsonParse(rawBody);
        if (!parsed.ok) {
          sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
          return;
        }
        const body = parsed.data;
        const result = policy.decideJitRequest(body.requestId, {
          approve: Boolean(body.approve),
          decidedBy: body.decidedBy || 'admin',
          durationMsOverride: body.durationMsOverride,
        });
        audit.log({
          eventType: 'JIT_DECISION',
          severity: 'info',
          identityId: result.request?.identityId || null,
          serviceId: result.request?.serviceId || null,
          outcome: result.ok ? result.request.status.toUpperCase() : result.error,
          details: { requestId: body.requestId, approve: Boolean(body.approve) },
        });
        sendJson(res, result.ok ? 200 : result.error === 'JIT_REQUEST_NOT_FOUND' ? 404 : 403, result);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/egress/check') {
        const parsed = safeJsonParse(rawBody);
        if (!parsed.ok) {
          sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
          return;
        }
        const body = parsed.data;
        const decision = policy.evaluateEgress(body.targetHost);
        audit.log({
          eventType: 'EGRESS_CHECK',
          severity: decision.allow ? 'info' : 'high',
          outcome: decision.allow ? 'ALLOWED' : 'BLOCKED',
          details: decision,
        });
        sendJson(res, decision.allow ? 200 : 403, decision);
        return;
      }

      if (req.method === 'POST' && pathname === '/api/kill-switch/session') {
        const parsed = safeJsonParse(rawBody);
        if (!parsed.ok) {
          sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
          return;
        }
        const body = parsed.data;
        const revoked = ca.revokeSession(body.sessionId, body.reason || 'manual_kill_switch');
        audit.log({
          eventType: 'MANUAL_KILL_SWITCH_SESSION',
          severity: 'critical',
          sessionId: body.sessionId,
          outcome: revoked ? 'REVOKED' : 'NOT_FOUND',
          details: { reason: body.reason || 'manual_kill_switch' },
        });
        sendJson(res, revoked ? 200 : 404, { ok: revoked, sessionId: body.sessionId });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/kill-switch/identity') {
        const parsed = safeJsonParse(rawBody);
        if (!parsed.ok) {
          sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
          return;
        }
        const body = parsed.data;
        if (body.action === 'unfreeze') {
          ca.unfreezeIdentity(body.identityId);
          anomaly.resetRiskScore(body.identityId);
          audit.log({
            eventType: 'IDENTITY_UNFROZEN',
            severity: 'info',
            identityId: body.identityId,
            outcome: 'UNFROZEN',
          });
          sendJson(res, 200, { ok: true, status: 'unfrozen' });
          return;
        }
        ca.freezeIdentity(body.identityId, body.reason || 'manual_kill_switch');
        policy.revokeJitForIdentity(body.identityId, body.reason || 'manual_kill_switch');
        tcpProxy.killTunnelsForIdentity(body.identityId, body.reason || 'manual_kill_switch');
        await haBus.broadcastKillSwitch({ type: 'FREEZE_IDENTITY', identityId: body.identityId });
        audit.log({
          eventType: 'MANUAL_KILL_SWITCH_IDENTITY',
          severity: 'critical',
          identityId: body.identityId,
          outcome: 'FROZEN',
          details: { reason: body.reason || 'manual_kill_switch' },
        });
        sendJson(res, 200, { ok: true, status: 'frozen' });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/kill-switch/service') {
        const parsed = safeJsonParse(rawBody);
        if (!parsed.ok) {
          sendJson(res, 400, { ok: false, error: 'INVALID_JSON' });
          return;
        }
        const body = parsed.data;
        if (body.action === 'unfreeze') {
          const ok = policy.unfreezeService(body.serviceId);
          sendJson(res, 200, { ok, status: 'active' });
          return;
        }
        const ok = policy.freezeService(body.serviceId, body.reason || 'manual_service_isolation');
        audit.log({
          eventType: 'SERVICE_ISOLATED',
          severity: 'critical',
          serviceId: body.serviceId,
          outcome: ok ? 'ISOLATED' : 'NOT_FOUND',
          details: { reason: body.reason || 'manual_service_isolation' },
        });
        sendJson(res, ok ? 200 : 404, { ok, status: 'isolated' });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/audit') {
        sendJson(res, 200, { ok: true, integrity: audit.verifyChain(), entries: audit.list(100) });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/siem/export') {
        const format = url.searchParams.get('format') || 'json';
        const payload = audit.exportForSiem(format);
        res.writeHead(200, {
          'Content-Type': format === 'syslog' ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8',
        });
        res.end(payload);
        return;
      }

      sendJson(res, 404, { ok: false, error: 'UNKNOWN_API_ROUTE' });
      return;
    }

    // ------------------------------------------------------------------
    // 4. Protected Zero-Trust Reverse Proxy Pipeline (/svc/*)
    // ------------------------------------------------------------------
    const service = policy.matchService(pathname);
    if (!service) {
      sendJson(res, 404, { ok: false, error: 'DEFAULT_DENY_ROUTE_NOT_FOUND' });
      return;
    }

    // 4a. Verify Session Token + Device/IP Binding (Phase 1)
    const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const auth = ca.verifySessionToken(token, { clientIp, deviceFingerprint });
    if (!auth.ok) {
      audit.log({
        eventType: 'ACCESS_DENIED_AUTH',
        severity: auth.error === 'SESSION_BINDING_MISMATCH' ? 'critical' : 'medium',
        identityId: auth.identityId || null,
        sessionId: auth.sessionId || null,
        serviceId: service.id,
        outcome: auth.error,
        details: { clientIp, deviceFingerprint, pathname },
      });
      if (auth.error === 'SESSION_BINDING_MISMATCH' && auth.identityId) {
        // Stolen session replay from another device/IP triggers immediate high-risk containment!
        anomaly.recordSignal({
          identityId: auth.identityId,
          sessionId: auth.sessionId,
          signalType: 'SESSION_HIJACK_BINDING_MISMATCH',
          points: 80,
          severity: 'critical',
          details: { clientIp, deviceFingerprint, pathname },
        });
      }
      sendJson(res, 401, { ok: false, error: auth.error });
      return;
    }

    const identity = auth.payload;

    // 4a-bis. Human-Factor Defenses: Device Posture, Impossible Travel, & Canary Honeytoken Trap
    const identityObj = ca.identities.get(identity.sub);
    const posture = humanDefense.checkDevicePosture(req.headers['x-device-posture'], {
      attestationHeader: req.headers['x-device-attestation'] || null,
      publicKey: identityObj ? identityObj.publicKey : null,
    });
    if (!posture.compliant) {
      audit.log({
        eventType: 'DEVICE_POSTURE_DENIED',
        severity: 'high',
        identityId: identity.sub,
        sessionId: identity.sid,
        serviceId: service.id,
        outcome: posture.reason,
      });
      sendJson(res, 403, { ok: false, error: posture.reason });
      return;
    }

    const travel = humanDefense.checkImpossibleTravel(identity.sub, req.headers['x-geo-country']);
    if (travel.impossible) {
      const sig = anomaly.recordSignal({
        identityId: identity.sub,
        sessionId: identity.sid,
        signalType: 'IMPOSSIBLE_TRAVEL_DETECTED',
        points: travel.riskPoints,
        severity: 'critical',
        details: travel,
      });
      sendJson(res, 403, {
        ok: false,
        error: 'IMPOSSIBLE_TRAVEL_DETECTED',
        killSwitchTriggered: sig.killSwitchTriggered,
      });
      return;
    }

    const canary = humanDefense.checkCanaryTrap(pathname);
    if (canary.triggered) {
      const sig = anomaly.recordSignal({
        identityId: identity.sub,
        sessionId: identity.sid,
        signalType: 'CANARY_HONEYTOKEN_TRIGGERED',
        points: canary.riskPoints,
        severity: 'critical',
        details: { matchedPath: canary.matchedPath, serviceId: service.id },
      });
      sendJson(res, 403, {
        ok: false,
        error: 'CANARY_HONEYTOKEN_TRIGGERED',
        killSwitchTriggered: sig.killSwitchTriggered,
      });
      return;
    }

    // 4b. Rate Limiting (Phase 3)
    const rl = waf.checkRateLimit(identity.sid);
    if (!rl.allowed) {
      const sig = anomaly.recordSignal({
        identityId: identity.sub,
        sessionId: identity.sid,
        signalType: 'RATE_LIMIT_EXCEEDED',
        points: rl.riskPoints,
        severity: 'high',
        details: { count: rl.count, limit: rl.limit, serviceId: service.id },
      });
      sendJson(res, 429, {
        ok: false,
        error: 'RATE_LIMIT_EXCEEDED',
        killSwitchTriggered: sig.killSwitchTriggered,
      });
      return;
    }

    // 4c-0. Threat Intelligence CISA KEV Signature Check
    const kevHit = threatIntel.checkKevSignatures(`${req.url} ${rawBody}`);
    if (kevHit.blocked) {
      const sig = anomaly.recordSignal({
        identityId: identity.sub,
        sessionId: identity.sid,
        signalType: `THREAT_INTEL_KEV_${kevHit.cveId}`,
        points: 60,
        severity: 'critical',
        details: kevHit,
      });
      sendJson(res, 403, {
        ok: false,
        error: 'THREAT_INTEL_KEV_BLOCKED',
        cveId: kevHit.cveId,
        killSwitchTriggered: sig.killSwitchTriggered,
      });
      return;
    }

    // 4c. Virtual Patching WAF Inspection (Phase 3)
    const wafResult = waf.inspectRequest({ url: req.url, headers: req.headers, body: rawBody });
    if (wafResult.monitored) {
      audit.log({
        eventType: 'WAF_MONITOR_DETECTED',
        severity: 'medium',
        identityId: identity.sub,
        sessionId: identity.sid,
        serviceId: service.id,
        outcome: 'MONITORED_ALLOWED',
        details: { ruleId: wafResult.ruleId, category: wafResult.category, matchedIn: wafResult.matchedIn },
      });
    }
    if (wafResult.blocked) {
      const sig = anomaly.recordSignal({
        identityId: identity.sub,
        sessionId: identity.sid,
        signalType: `WAF_${wafResult.category}`,
        points: wafResult.riskPoints,
        severity: wafResult.severity,
        details: { ruleId: wafResult.ruleId, matchedIn: wafResult.matchedIn, serviceId: service.id },
      });
      sendJson(res, 403, {
        ok: false,
        error: 'VIRTUAL_PATCH_BLOCKED',
        ruleId: wafResult.ruleId,
        category: wafResult.category,
        riskScore: sig.riskScore,
        killSwitchTriggered: sig.killSwitchTriggered,
      });
      return;
    }

    // 4d. Default-Deny Micro-segmentation, Vendor Isolation & JIT Policy Check (Phase 2)
    const decision = policy.evaluateAccess({
      identity,
      service,
      method: req.method,
      pathname,
    });
    if (!decision.allow) {
      audit.log({
        eventType: 'POLICY_DENIED',
        severity: 'medium',
        identityId: identity.sub,
        sessionId: identity.sid,
        serviceId: service.id,
        outcome: decision.reason,
        details: { method: req.method, pathname },
      });
      if (
        decision.reason === 'ROLE_DENIED_BY_SEGMENTATION' ||
        decision.reason === 'VENDOR_ISOLATION_VIOLATION'
      ) {
        anomaly.recordSignal({
          identityId: identity.sub,
          sessionId: identity.sid,
          signalType: 'LATERAL_MOVEMENT_ATTEMPT',
          points: 35,
          severity: 'high',
          details: { serviceId: service.id, reason: decision.reason },
        });
      }
      const hint =
        decision.reason === 'JIT_GRANT_REQUIRED'
          ? `Run: ztctl jit --service ${service.id} --minutes 15 --reason "business justification"`
          : undefined;
      sendJson(res, 403, { ok: false, error: decision.reason, ...(hint ? { hint } : {}) });
      return;
    }

    // 4d-0. Kubernetes API Guard (when service tier is 'kubernetes' or prefix starts with /svc/k8s)
    if (service.tier === 'kubernetes' || service.prefix.startsWith('/svc/k8s')) {
      const k8sPath = pathname.slice(service.prefix.length) || '/';
      const k8sRes = k8sGuard.inspect({ method: req.method, k8sPath, role: identity.role });
      if (k8sRes.blocked) {
        const sig = anomaly.recordSignal({
          identityId: identity.sub,
          sessionId: identity.sid,
          signalType: `K8S_GUARD_${k8sRes.category}`,
          points: k8sRes.riskPoints,
          severity: k8sRes.severity,
          details: k8sRes,
        });
        sendJson(res, 403, {
          ok: false,
          error: 'K8S_GUARD_BLOCKED',
          ruleId: k8sRes.ruleId,
          category: k8sRes.category,
          killSwitchTriggered: sig.killSwitchTriggered,
        });
        return;
      }
    }

    // 4d-bis. UEBA Behavioral Baseline Check
    const ueba = anomaly.observeBehavior({
      identityId: identity.sub,
      sessionId: identity.sid,
      serviceId: service.id,
      tier: service.tier,
    });
    if (ueba.killSwitchTriggered) {
      tcpProxy.killTunnelsForIdentity(identity.sub, 'ueba_auto_kill_switch');
      sendJson(res, 403, { ok: false, error: 'UEBA_AUTO_CONTAINED' });
      return;
    }

    // 4e. Audit & Forward to Hidden Internal/Legacy Backend (Phase 1 + 4)
    audit.log({
      eventType: 'PROXY_ACCESS_ALLOWED',
      severity: 'info',
      identityId: identity.sub,
      sessionId: identity.sid,
      serviceId: service.id,
      outcome: 'ALLOWED',
      details: { method: req.method, pathname, certSerial: identity.certSerial },
    });

    proxyToUpstream(req, res, { service, identity, rawBody });
    } catch {
      if (!res.headersSent) {
        sendJson(res, 500, { ok: false, error: 'INTERNAL_GATEWAY_ERROR' });
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  };

  let server;
  let adminServer = null;
  let tlsInfo = null;
  const publicHandler = createRequestHandler('public');
  const adminHandler = createRequestHandler('admin');

  if (config.tls) {
    tlsInfo = loadOrCreateTlsCert(config.tlsCertDir || 'data/certs', config.tlsCommonName || 'localhost');
    server = https.createServer(
      { key: tlsInfo.key, cert: tlsInfo.cert, minVersion: 'TLSv1.2' },
      publicHandler
    );
    if (isolateAdminPlane) {
      adminServer = https.createServer(
        { key: tlsInfo.key, cert: tlsInfo.cert, minVersion: 'TLSv1.2' },
        adminHandler
      );
    }
  } else {
    server = http.createServer(publicHandler);
    if (isolateAdminPlane) {
      adminServer = http.createServer(adminHandler);
    }
  }

  return {
    server,
    adminServer,
    config,
    store,
    ca,
    policy,
    waf,
    k8sGuard,
    threatIntel,
    humanDefense,
    notifier,
    anomaly,
    audit,
    tcpProxy,
    oidc,
    saml,
    ldap,
    hsm,
    haBus,
    tlsInfo,
  };
}

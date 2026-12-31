#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/**
 * ztctl — Sovereign Zero-Trust Operator & Developer CLI (Teleport `tsh` equivalent).
 * Usage:
 *   ztctl login --url http://127.0.0.1:8443 --id admin-01 --key data/admin-01.private.pem
 *   ztctl jit --service legacy-border-db --minutes 15 --reason "Incident check"
 *   ztctl status --url http://127.0.0.1:8443 --admin-key <key>
 *   ztctl tunnel --admin-key <key> --protocol postgres --target 127.0.0.1:5432 --tls
 *   ztctl kill --admin-key <key> --identity <id> | --session <sid>
 */

function parseArgs(argv) {
  const cmd = argv[2] || 'help';
  const flags = Object.create(null);
  for (let i = 3; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const k = a.slice(2);
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[k] = true;
      } else {
        flags[k] = next;
        i++;
      }
    }
  }
  return { cmd, flags };
}

function sanitizeGatewayUrl(rawUrl) {
  const parsed = new URL(String(rawUrl || 'http://127.0.0.1:8443'));
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Gateway URL must use http:// or https://');
  }
  return `${parsed.protocol}//${parsed.host}`;
}

function sanitizeFilePath(rawPath) {
  const s = String(rawPath || '');
  if (!s || s.includes('\0')) throw new Error('Invalid file path');
  const resolved = path.resolve(s);
  const allowedRoots = [path.resolve(process.cwd()), path.resolve(os.homedir()), path.resolve(os.tmpdir())];
  const isAllowed = allowedRoots.some((root) => resolved === root || resolved.startsWith(root + path.sep));
  if (!isAllowed) {
    throw new Error('File path must reside within the working directory, home directory, or temp directory');
  }
  return resolved;
}

function getSessionFile(flags) {
  return flags['session-file'] ? sanitizeFilePath(flags['session-file']) : path.join(os.homedir(), '.ztctl-session.json');
}

function loadSession(flags) {
  const f = getSessionFile(flags);
  if (!fs.existsSync(f)) throw new Error(`No saved session found at ${f}. Run 'ztctl login' first.`);
  return JSON.parse(fs.readFileSync(f, 'utf8'));
}

async function main() {
  const { cmd, flags } = parseArgs(process.argv);
  const defaultUrl = sanitizeGatewayUrl(flags.url || process.env.ZT_URL || 'http://127.0.0.1:8443');

  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    console.log(`ztctl — Sovereign Zero-Trust CLI v2.0.0
Commands:
  login   --url <url> --id <identityId> --key <privateKey.pem> [--device <fp>]
  jit     --service <serviceId> [--minutes 15] [--reason "..."]
  status  --url <url> --admin-key <key>
  tunnel  --url <url> --admin-key <key> --protocol <ssh|postgres|mongodb> --target <host:port> [--tls]
  kill    --url <url> --admin-key <key> (--session <sid> | --identity <id>)`);
    return;
  }

  if (cmd === 'login') {
    const id = flags.id;
    const keyPath = sanitizeFilePath(flags.key);
    const device = flags.device || `ztctl-${os.hostname()}`;
    if (!id || !flags.key) throw new Error('login requires --id and --key');
    const privPem = fs.readFileSync(keyPath, 'utf8');

    const chRes = await fetch(`${defaultUrl}/auth/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identityId: id }),
      signal: AbortSignal.timeout(10000),
    });
    const ch = await chRes.json();
    if (!chRes.ok || !ch.ok) throw new Error(`Challenge failed: ${ch.error || chRes.status}`);

    const signatureBase64 = crypto
      .sign(null, Buffer.from(ch.nonce, 'utf8'), crypto.createPrivateKey(privPem))
      .toString('base64');

    const verRes = await fetch(`${defaultUrl}/auth/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Device-Fingerprint': device },
      body: JSON.stringify({ identityId: id, nonce: ch.nonce, signatureBase64 }),
      signal: AbortSignal.timeout(10000),
    });
    const ver = await verRes.json();
    if (!verRes.ok || !ver.ok) throw new Error(`Verify failed: ${ver.error || verRes.status}`);

    const saved = { url: defaultUrl, device, token: ver.token, session: ver.session };
    const sessionFile = getSessionFile(flags);
    fs.writeFileSync(sessionFile, JSON.stringify(saved, null, 2), { encoding: 'utf8', mode: 0o600 });
    console.log(JSON.stringify({ ok: true, action: 'login', sessionId: ver.session.sessionId, role: ver.session.role }));
    return;
  }

  if (cmd === 'jit') {
    const sess = loadSession(flags);
    if (!flags.service) throw new Error('jit requires --service');
    const jitBaseUrl = sanitizeGatewayUrl(flags.url || sess.url);
    const res = await fetch(`${jitBaseUrl}/api/jit/request`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${sess.token}`,
        'X-Device-Fingerprint': sess.device,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        serviceId: flags.service,
        durationMinutes: Number(flags.minutes || 15),
        justification: flags.reason || 'ztctl operator request',
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(`JIT request failed: ${data.error || res.status}`);
    console.log(JSON.stringify(data));
    return;
  }

  const adminKey = flags['admin-key'] || process.env.ZT_ADMIN_KEY;
  if (!adminKey) throw new Error(`${cmd} requires --admin-key or ZT_ADMIN_KEY`);

  if (cmd === 'status') {
    const res = await fetch(`${defaultUrl}/api/overview`, { headers: { 'X-Admin-Key': adminKey } });
    const data = await res.json();
    if (!res.ok) throw new Error(`Status failed: ${data.error || res.status}`);
    console.log(
      JSON.stringify({
        ok: true,
        caFingerprint: data.caFingerprint,
        services: data.services.length,
        activeSessions: data.sessions.filter((s) => s.status === 'active').length,
        alerts: data.alerts.length,
        auditValid: data.auditIntegrity.valid,
      })
    );
    return;
  }

  if (cmd === 'tunnel') {
    if (!flags.target) throw new Error('tunnel requires --target host:port');
    const rawTarget = String(flags.target);
    const lastColon = rawTarget.lastIndexOf(':');
    if (lastColon <= 0) throw new Error('tunnel --target must be host:port');
    const targetHost = rawTarget.slice(0, lastColon).replace(/^\[|\]$/g, '');
    const targetPort = Number(rawTarget.slice(lastColon + 1));
    if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
      throw new Error('tunnel target port must be an integer between 1 and 65535');
    }
    const res = await fetch(`${defaultUrl}/api/tcp/tunnel`, {
      method: 'POST',
      headers: { 'X-Admin-Key': adminKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identityId: flags.id || 'admin-01',
        serviceId: flags.service || 'ztctl-tunnel',
        protocol: flags.protocol || 'ssh-bastion',
        targetHost,
        targetPort,
        useTls: Boolean(flags.tls || flags['pg-ssl']),
        pgSslHandshake: Boolean(flags['pg-ssl']),
      }),
      signal: AbortSignal.timeout(10000),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(`Tunnel failed: ${data.error || res.status}`);
    console.log(JSON.stringify(data));
    return;
  }

  if (cmd === 'kill') {
    if (!flags.identity && !flags.session) {
      throw new Error('kill requires --identity <id> or --session <sid>');
    }
    const isIdentity = Boolean(flags.identity);
    const endpoint = isIdentity ? '/api/kill-switch/identity' : '/api/kill-switch/session';
    const payload = isIdentity
      ? { identityId: flags.identity, reason: 'ztctl_manual_kill' }
      : { sessionId: flags.session, reason: 'ztctl_manual_kill' };
    const res = await fetch(`${defaultUrl}${endpoint}`, {
      method: 'POST',
      headers: { 'X-Admin-Key': adminKey, 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(10000),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(`Kill failed: ${data.error || res.status}`);
    console.log(JSON.stringify(data));
    return;
  }

  throw new Error(`Unknown command: ${cmd}. Run 'ztctl help'.`);
}

main().catch((err) => {
  console.error(`ztctl error: ${err.message}`);
  process.exit(1);
});

import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import { generateSelfSignedTlsCert } from '../crypto/tls.js';

// Destructive / exfiltration SQL statements blocked in Protocol-Aware Database mode
const DANGEROUS_SQL_PATTERNS = [
  { id: 'SQL-GUARD-DROP', pattern: /\bDROP\s+(TABLE|DATABASE|SCHEMA)\b/i },
  { id: 'SQL-GUARD-TRUNCATE', pattern: /\bTRUNCATE\s+(?:TABLE\s+)?[a-zA-Z0-9_."]+/i },
  { id: 'SQL-GUARD-COPY-EXEC', pattern: /\bCOPY\s+\S{1,120}\s+(?:TO|FROM)\s+PROGRAM\b/i },
  { id: 'SQL-GUARD-ROLE', pattern: /\bALTER\s+(ROLE|USER)\b/i },
];

// Destructive / credential-dump SSH shell commands blocked in SSH Bastion mode
const DANGEROUS_SSH_PATTERNS = [
  { id: 'SSH-GUARD-RM-ROOT', pattern: /\brm\s+-[a-z]{0,4}r[a-z]{0,4}f[a-z]{0,4}\s+\/(?:\s|$)/i },
  { id: 'SSH-GUARD-SHADOW', pattern: /\b(cat|less|more|head|tail)\s+\/etc\/shadow\b/i },
  { id: 'SSH-GUARD-CURL-SH', pattern: /\b(?:curl|wget)\s+[^|\r\n]{1,200}\|\s*(?:sh|bash)\b/i },
  { id: 'SSH-GUARD-REVSHELL', pattern: /\b(?:nc|ncat|bash)\s+[^\r\n]{0,160}(?:-e\s+\/bin\/|\/dev\/tcp\/)/i },
];

// Destructive / injection MongoDB & NoSQL operations blocked in MongoDB Guard mode
const DANGEROUS_MONGO_PATTERNS = [
  { id: 'MONGO-GUARD-DROP-DB', pattern: /\b(dropDatabase|dropCollection|drop\s*\(\s*\))\b/i },
  { id: 'MONGO-GUARD-WHERE-JS', pattern: /(\$where\b|db\.eval\s*\()/i },
  { id: 'MONGO-GUARD-DELETE-ALL', pattern: /\bdeleteMany\s*\(\s*\{\s*\}\s*\)/i },
];

/**
 * Real PostgreSQL v3 Wire-Protocol Frontend Message Parser.
 * Extracts SQL statements from binary 'Q' (Simple Query, 0x51) and 'P' (Extended Parse, 0x50)
 * messages across fragmented TCP packets without breaking plain-text test streams.
 */
export function extractPostgresWireQueries(buf) {
  const queries = [];
  let offset = 0;
  while (offset + 5 <= buf.length) {
    const msgType = buf[offset];
    if (msgType !== 0x51 && msgType !== 0x50) {
      // Not a PostgreSQL 'Q'/'P' wire frame (e.g. startup packet or plain-text stream)
      return { queries, remaining: Buffer.alloc(0) };
    }
    const msgLen = buf.readInt32BE(offset + 1);
    if (msgLen < 4 || msgLen > 1024 * 1024) {
      return { queries, remaining: Buffer.alloc(0) };
    }
    const totalLen = 1 + msgLen;
    if (offset + totalLen > buf.length) {
      // Incomplete wire frame — retain tail until next TCP packet arrives
      return { queries, remaining: buf.subarray(offset) };
    }
    const body = buf.subarray(offset + 5, offset + totalLen);
    if (msgType === 0x51) {
      // 'Q': null-terminated SQL query string
      const nul = body.indexOf(0x00);
      const sql = (nul === -1 ? body : body.subarray(0, nul)).toString('utf8');
      if (sql) queries.push(sql);
    } else if (msgType === 0x50) {
      // 'P': stmtName\0 + query\0 + int16 numParams + ...
      const firstNul = body.indexOf(0x00);
      if (firstNul !== -1) {
        const rest = body.subarray(firstNul + 1);
        const secondNul = rest.indexOf(0x00);
        const sql = (secondNul === -1 ? rest : rest.subarray(0, secondNul)).toString('utf8');
        if (sql) queries.push(sql);
      }
    }
    offset += totalLen;
  }
  return { queries, remaining: offset < buf.length ? buf.subarray(offset) : Buffer.alloc(0) };
}

/**
 * Zero-Trust Non-HTTP Protocol Proxy (TCP / SSH / PostgreSQL / RDP) with Full Session Recording
 * and Protocol-Aware SQL Guard (blocks destructive DB statements mid-stream).
 */
export class ZeroTrustTcpProxyManager {
  constructor({ audit, store = null }) {
    this.audit = audit;
    this.store = store;
    this.activeTunnels = new Map(); // tunnelId -> { server, sockets: Set, meta }
    this.recordings = [];
  }

  /**
   * Open an ephemeral Zero-Trust TCP (or TLS-Terminated SQL) tunnel to a protected SSH / DB / RDP backend.
   * When `useTls: true`, terminates TLS inside the proxy so SQL Guard can inspect encrypted DB queries!
   */
  async openTunnel({
    identityId,
    sessionId,
    serviceId,
    protocol = 'ssh',
    targetHost,
    targetPort,
    useTls = false,
    pgSslHandshake = false,
    maxDurationMs = 15 * 60 * 1000,
  }) {
    const tunnelId = `tun_${crypto.randomBytes(6).toString('hex')}`;
    const sockets = new Set();
    const recording = {
      id: `rec_${crypto.randomBytes(6).toString('hex')}`,
      identityId,
      serviceId,
      protocol: useTls ? `${protocol}+tls` : protocol,
      startedAt: new Date().toISOString(),
      endedAt: null,
      bytesIn: 0,
      bytesOut: 0,
      transcript: '',
    };

    const onClientConnection = (clientSocket) => {
      sockets.add(clientSocket);
      const upstream = net.createConnection({ host: targetHost, port: targetPort });
      sockets.add(upstream);
      let rollingClientBuf = '';
      let pgWireBuf = Buffer.alloc(0);
      let cleaned = false;

      const persistSafe = () => {
        if (!this.store) return;
        try {
          this.store.saveTcpRecording(recording);
        } catch {
          // Ignore if store already closed during shutdown
        }
      };

      clientSocket.on('data', (chunk) => {
        recording.bytesIn += chunk.length;
        const text = chunk.toString('utf8').replace(/[^\x20-\x7E\r\n\t]/g, '.');
        // Rolling inspection window prevents split-TCP-chunk bypasses across packet boundaries
        rollingClientBuf = (rollingClientBuf + text).slice(-512);
        // Record printable command/protocol transcript (capped at 16KB per session)
        if (recording.transcript.length < 16384) {
          recording.transcript += `[IN] ${text}\n`;
        }

        // Protocol-Aware SQL Guard for postgres / mysql / sql tunnels
        // Inspects BOTH real PostgreSQL v3 binary wire frames ('Q'/'P') and rolling text window
        if (protocol === 'postgres' || protocol === 'mysql' || protocol === 'sql') {
          let extractedQueries = [];
          if (protocol === 'postgres') {
            pgWireBuf = Buffer.concat([pgWireBuf, chunk]);
            if (pgWireBuf.length > 65536) pgWireBuf = pgWireBuf.subarray(-32768);
            const parsed = extractPostgresWireQueries(pgWireBuf);
            extractedQueries = parsed.queries;
            pgWireBuf = parsed.remaining;
          }
          const inspectTargets = extractedQueries.length > 0 ? extractedQueries : [rollingClientBuf];
          const hit = inspectTargets
            .map((sql) => DANGEROUS_SQL_PATTERNS.find((r) => r.pattern.test(sql)))
            .find(Boolean);
          if (hit) {
            recording.transcript += `[BLOCKED:${hit.id}] Destructive query blocked by Sovereign SQL Guard\n`;
            persistSafe();
            this.audit.log({
              eventType: 'DB_PROTOCOL_BLOCKED_QUERY',
              severity: 'critical',
              identityId,
              sessionId,
              serviceId,
              outcome: hit.id,
              details: { tunnelId, protocol, ruleId: hit.id },
            });
            clientSocket.end(`ERROR: SOVEREIGN_SQL_GUARD_BLOCKED (${hit.id})\n`);
            upstream.destroy();
            return;
          }
        }

        // Protocol-Aware SSH Bastion Command Guard
        if (protocol === 'ssh-bastion') {
          const hit = DANGEROUS_SSH_PATTERNS.find((r) => r.pattern.test(rollingClientBuf));
          if (hit) {
            recording.transcript += `[BLOCKED:${hit.id}] Dangerous SSH command blocked by Sovereign Bastion\n`;
            persistSafe();
            this.audit.log({
              eventType: 'SSH_BASTION_BLOCKED_CMD',
              severity: 'critical',
              identityId,
              sessionId,
              serviceId,
              outcome: hit.id,
              details: { tunnelId, protocol, ruleId: hit.id },
            });
            clientSocket.end(`ERROR: SOVEREIGN_SSH_BASTION_BLOCKED (${hit.id})\n`);
            upstream.destroy();
            return;
          }
        }

        // Protocol-Aware MongoDB / NoSQL Guard
        if (protocol === 'mongodb' || protocol === 'nosql') {
          const hit = DANGEROUS_MONGO_PATTERNS.find((r) => r.pattern.test(rollingClientBuf));
          if (hit) {
            recording.transcript += `[BLOCKED:${hit.id}] Destructive NoSQL/MongoDB command blocked\n`;
            persistSafe();
            this.audit.log({
              eventType: 'MONGODB_GUARD_BLOCKED_CMD',
              severity: 'critical',
              identityId,
              sessionId,
              serviceId,
              outcome: hit.id,
              details: { tunnelId, protocol, ruleId: hit.id },
            });
            clientSocket.end(`ERROR: SOVEREIGN_MONGODB_GUARD_BLOCKED (${hit.id})\n`);
            upstream.destroy();
            return;
          }
        }

        persistSafe();
        if (!upstream.destroyed) upstream.write(chunk);
      });

      upstream.on('data', (chunk) => {
        recording.bytesOut += chunk.length;
        if (recording.transcript.length < 16384) {
          const text = chunk.toString('utf8').replace(/[^\x20-\x7E\r\n\t]/g, '.');
          recording.transcript += `[OUT] ${text}\n`;
        }
        persistSafe();
        if (!clientSocket.destroyed) clientSocket.write(chunk);
      });

      const cleanup = () => {
        if (cleaned) return;
        cleaned = true;
        sockets.delete(clientSocket);
        sockets.delete(upstream);
        clientSocket.destroy();
        upstream.destroy();
        recording.endedAt = new Date().toISOString();
        persistSafe();
      };

      clientSocket.on('close', cleanup);
      clientSocket.on('error', cleanup);
      upstream.on('close', cleanup);
      upstream.on('error', cleanup);
    };

    let server;
    if (useTls && pgSslHandshake) {
      const { keyPem, certPem } = generateSelfSignedTlsCert({ commonName: 'localhost' });
      const PG_SSL_REQUEST = Buffer.from([0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f]);

      // Real PostgreSQL SSLRequest 8-byte handshake -> reply 'S' -> upgrade socket to TLS
      server = net.createServer((rawSocket) => {
        sockets.add(rawSocket);
        rawSocket.on('error', () => {});
        rawSocket.on('close', () => sockets.delete(rawSocket));
        let handshakeBuf = Buffer.alloc(0);
        const hsTimer = setTimeout(() => {
          sockets.delete(rawSocket);
          rawSocket.destroy();
        }, 5000);
        hsTimer.unref();

        const onHandshakeData = (chunk) => {
          handshakeBuf = Buffer.concat([handshakeBuf, chunk]);
          if (handshakeBuf.length < 8) return;
          clearTimeout(hsTimer);
          rawSocket.off('data', onHandshakeData);
          if (handshakeBuf.subarray(0, 8).equals(PG_SSL_REQUEST)) {
            rawSocket.write('S');
            const tlsSock = new tls.TLSSocket(rawSocket, {
              isServer: true,
              key: keyPem,
              cert: certPem,
              minVersion: 'TLSv1.2',
            });
            tlsSock.on('error', () => {});
            onClientConnection(tlsSock);
          } else {
            rawSocket.end('N', () => rawSocket.destroy());
          }
        };
        rawSocket.on('data', onHandshakeData);
      });
    } else if (useTls) {
      const { keyPem, certPem } = generateSelfSignedTlsCert({ commonName: 'localhost' });
      server = tls.createServer({ key: keyPem, cert: certPem, minVersion: 'TLSv1.2' }, onClientConnection);
    } else {
      server = net.createServer(onClientConnection);
    }

    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });

    const localPort = server.address().port;
    const safeDurationMs = Math.min(Math.max(Number(maxDurationMs) || 15 * 60 * 1000, 1000), 60 * 60 * 1000);
    const timer = setTimeout(() => this.closeTunnel(tunnelId, 'ttl_expired'), safeDurationMs);
    timer.unref();

    const meta = {
      tunnelId,
      recordingId: recording.id,
      identityId,
      sessionId,
      serviceId,
      protocol,
      localHost: '127.0.0.1',
      localPort,
      target: `${targetHost}:${targetPort}`,
      startedAt: recording.startedAt,
      status: 'active',
    };

    this.activeTunnels.set(tunnelId, { server, sockets, timer, meta, recording });
    this.recordings.push(recording);
    if (this.store) this.store.saveTcpRecording(recording);

    this.audit.log({
      eventType: 'TCP_TUNNEL_OPENED',
      severity: 'info',
      identityId,
      sessionId,
      serviceId,
      outcome: 'OPENED',
      details: { tunnelId, protocol, localPort, target: meta.target },
    });

    return meta;
  }

  closeTunnel(tunnelId, reason = 'manual_close') {
    const entry = this.activeTunnels.get(tunnelId);
    if (!entry) return false;
    clearTimeout(entry.timer);
    for (const sock of entry.sockets) sock.destroy();
    entry.server.close();
    entry.meta.status = 'closed';
    entry.recording.endedAt = new Date().toISOString();
    if (this.store) this.store.saveTcpRecording(entry.recording);
    this.activeTunnels.delete(tunnelId);

    this.audit.log({
      eventType: 'TCP_TUNNEL_CLOSED',
      severity: reason.includes('kill') ? 'critical' : 'info',
      identityId: entry.meta.identityId,
      sessionId: entry.meta.sessionId,
      serviceId: entry.meta.serviceId,
      outcome: 'CLOSED',
      details: { tunnelId, reason, bytesIn: entry.recording.bytesIn, bytesOut: entry.recording.bytesOut },
    });
    return true;
  }

  killTunnelsForIdentity(identityId, reason = 'kill_switch') {
    let closed = 0;
    for (const [tid, entry] of this.activeTunnels.entries()) {
      if (entry.meta.identityId === identityId) {
        this.closeTunnel(tid, reason);
        closed++;
      }
    }
    return closed;
  }

  listTunnels() {
    return Array.from(this.activeTunnels.values()).map((e) => e.meta);
  }

  listRecordings(limit = 50) {
    if (this.store) return this.store.listTcpRecordings(limit);
    return this.recordings.slice(-limit).reverse();
  }

  closeAll() {
    for (const tid of Array.from(this.activeTunnels.keys())) {
      this.closeTunnel(tid, 'server_shutdown');
    }
  }
}

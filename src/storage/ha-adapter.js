import net from 'node:net';
import EventEmitter from 'node:events';

/**
 * Multi-Node Active-Active HA Bus & PostgreSQL/Redis Adapter (Zero Dependencies).
 * - Implements a pure Node.js Redis RESP2 wire-protocol client (PUBLISH / SUBSCRIBE)
 *   so Kill-Switch revocations broadcast across multiple gateway nodes in < 5ms.
 * - Includes the PostgreSQL HA schema DDL for multi-node deployments.
 */

export const POSTGRES_HA_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS zt_identities (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  role TEXT NOT NULL,
  vendor_scope TEXT,
  public_key_pem TEXT NOT NULL,
  registered_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS zt_sessions (
  session_id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL,
  cert_serial TEXT NOT NULL,
  status TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS zt_audit_logs (
  seq BIGSERIAL PRIMARY KEY,
  timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  event_type TEXT NOT NULL,
  identity_id TEXT,
  outcome TEXT NOT NULL,
  prev_hash CHAR(64) NOT NULL,
  hash CHAR(64) NOT NULL
);
`;

export function encodeRespCommand(args) {
  let out = `*${args.length}\r\n`;
  for (const arg of args) {
    const s = String(arg);
    out += `$${Buffer.byteLength(s, 'utf8')}\r\n${s}\r\n`;
  }
  return out;
}

/**
 * Lightweight Multi-Node Kill-Switch Event Bus.
 * Uses Redis RESP Pub/Sub when redisHost is configured, or in-process EventEmitter for single-node mode.
 */
export class MultiNodeKillSwitchBus extends EventEmitter {
  constructor({
    nodeId = `node-${process.pid}`,
    redisHost = null,
    redisPort = 6379,
    redisPassword = process.env.ZT_REDIS_PASSWORD || null,
    channel = 'sovereign:killswitch',
  } = {}) {
    super();
    this.nodeId = nodeId;
    this.redisHost = redisHost;
    this.redisPort = redisPort;
    this.redisPassword = redisPassword;
    this.channel = channel;
    this.subSocket = null;
    this._closed = false;
    this._reconnectTimer = null;
  }

  /**
   * Broadcast a Kill-Switch revocation event to all peer gateway nodes.
   */
  async broadcastKillSwitch(event) {
    const payload = JSON.stringify({ ...event, originNode: this.nodeId, ts: Date.now() });
    this.emit('local_broadcast', JSON.parse(payload));

    if (!this.redisHost) return { delivered: 'local', channel: this.channel };

    return new Promise((resolve, reject) => {
      const sock = net.createConnection({ host: this.redisHost, port: this.redisPort }, () => {
        if (this.redisPassword) {
          sock.write(encodeRespCommand(['AUTH', this.redisPassword]));
        }
        sock.write(encodeRespCommand(['PUBLISH', this.channel, payload]));
      });
      sock.setTimeout(3000, () => {
        sock.destroy();
        reject(new Error('REDIS_PUBLISH_TIMEOUT'));
      });
      sock.once('data', (resp) => {
        const str = resp.toString('utf8');
        sock.end();
        if (str.startsWith('-')) {
          reject(new Error(`REDIS_PUBLISH_ERROR: ${str.trim()}`));
          return;
        }
        resolve({ delivered: 'redis-pubsub', channel: this.channel });
      });
      sock.on('error', reject);
    });
  }

  /**
   * Subscribe to peer Kill-Switch broadcasts over Redis RESP2 with incremental framing.
   */
  connectSubscriber(onKillEvent) {
    if (!this.redisHost || this._closed) return false;
    let streamBuf = '';

    const handleFrameLine = (line) => {
      if (!line.startsWith('{') || !line.endsWith('}')) return;
      try {
        const parsed = JSON.parse(line);
        if (parsed && parsed.originNode && parsed.originNode !== this.nodeId) {
          onKillEvent(parsed);
        }
      } catch {
        // Ignore non-JSON RESP lines
      }
    };

    const connect = () => {
      if (this._closed) return;
      this.subSocket = net.createConnection({ host: this.redisHost, port: this.redisPort }, () => {
        if (this.redisPassword) {
          this.subSocket.write(encodeRespCommand(['AUTH', this.redisPassword]));
        }
        this.subSocket.write(encodeRespCommand(['SUBSCRIBE', this.channel]));
      });
      this.subSocket.on('data', (chunk) => {
        streamBuf += chunk.toString('utf8');
        if (streamBuf.length > 65536) streamBuf = streamBuf.slice(-32768);
        let idx;
        while ((idx = streamBuf.indexOf('\r\n')) !== -1) {
          const line = streamBuf.slice(0, idx);
          streamBuf = streamBuf.slice(idx + 2);
          handleFrameLine(line);
        }
      });
      this.subSocket.on('error', () => {});
      this.subSocket.on('close', () => {
        if (this._closed) return;
        this._reconnectTimer = setTimeout(connect, 2000);
        this._reconnectTimer.unref();
      });
    };

    connect();
    return true;
  }

  close() {
    this._closed = true;
    if (this._reconnectTimer) clearTimeout(this._reconnectTimer);
    if (this.subSocket) this.subSocket.destroy();
  }
}

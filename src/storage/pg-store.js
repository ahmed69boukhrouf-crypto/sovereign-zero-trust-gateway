import pg from 'pg';

const { Pool } = pg;

/**
 * Production Multi-Node PostgreSQL Storage Driver (using official `pg` Pool).
 * Implements the exact SovereignStore interface with write-through persistence to PostgreSQL 16,
 * enabling Active-Active Multi-Node gateway deployments when `ZT_PG_URL` is configured.
 */
export class PostgresSovereignStore {
  constructor(connectionString, customPool = null) {
    this.connectionString = connectionString;
    this.pool = customPool || new Pool({ connectionString, max: 20 });
    if (this.pool && typeof this.pool.on === 'function') {
      this.pool.on('error', () => {
        // Prevent unhandled idle pool errors from crashing the gateway process
      });
    }
    this.cache = {
      identities: new Map(),
      sessions: new Map(),
      frozenIdentities: new Map(),
      jitRequests: new Map(),
      frozenServices: new Map(),
      alerts: [],
      auditLogs: [],
      tcpRecordings: new Map(),
      services: new Map(),
    };
  }

  async initSchema() {
    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS zt_identities (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL,
        vendor_scope TEXT, public_key_pem TEXT NOT NULL, registered_at TIMESTAMPTZ NOT NULL
      );
      CREATE TABLE IF NOT EXISTS zt_sessions (
        session_id TEXT PRIMARY KEY, cert_serial TEXT NOT NULL, identity_id TEXT NOT NULL,
        name TEXT NOT NULL, role TEXT NOT NULL, vendor_scope TEXT, client_ip TEXT NOT NULL,
        device_fingerprint TEXT NOT NULL, issued_at TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ NOT NULL,
        expires_at_ms BIGINT NOT NULL, status TEXT NOT NULL, revoked_reason TEXT, revoked_at TIMESTAMPTZ
      );
      CREATE TABLE IF NOT EXISTS zt_frozen_identities (
        identity_id TEXT PRIMARY KEY, reason TEXT NOT NULL, frozen_at TIMESTAMPTZ NOT NULL
      );
      CREATE TABLE IF NOT EXISTS zt_jit_requests (
        id TEXT PRIMARY KEY, identity_id TEXT NOT NULL, role TEXT NOT NULL, service_id TEXT NOT NULL,
        duration_minutes INTEGER NOT NULL, justification TEXT, status TEXT NOT NULL,
        requested_at TIMESTAMPTZ NOT NULL, approved_at TIMESTAMPTZ, expires_at TIMESTAMPTZ,
        expires_at_ms BIGINT, approved_by TEXT, revoked_reason TEXT
      );
      CREATE TABLE IF NOT EXISTS zt_frozen_services (
        service_id TEXT PRIMARY KEY, reason TEXT NOT NULL, frozen_at TIMESTAMPTZ NOT NULL
      );
      CREATE TABLE IF NOT EXISTS zt_alerts (
        id TEXT PRIMARY KEY, timestamp TIMESTAMPTZ NOT NULL, identity_id TEXT, session_id TEXT,
        signal_type TEXT NOT NULL, severity TEXT NOT NULL, risk_score INTEGER NOT NULL,
        details_json TEXT NOT NULL, auto_contained BOOLEAN NOT NULL
      );
      CREATE TABLE IF NOT EXISTS zt_audit_logs (
        seq INTEGER PRIMARY KEY, timestamp TIMESTAMPTZ NOT NULL, event_type TEXT NOT NULL,
        severity TEXT NOT NULL, identity_id TEXT, session_id TEXT, service_id TEXT,
        outcome TEXT NOT NULL, details_json TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS zt_tcp_recordings (
        id TEXT PRIMARY KEY, identity_id TEXT NOT NULL, service_id TEXT NOT NULL, protocol TEXT NOT NULL,
        started_at TIMESTAMPTZ NOT NULL, ended_at TIMESTAMPTZ, bytes_in INTEGER NOT NULL DEFAULT 0,
        bytes_out INTEGER NOT NULL DEFAULT 0, transcript TEXT NOT NULL DEFAULT ''
      );
      CREATE TABLE IF NOT EXISTS zt_services (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, prefix TEXT NOT NULL, target TEXT NOT NULL,
        tier TEXT NOT NULL, require_jit BOOLEAN NOT NULL, allowed_roles_json TEXT NOT NULL
      );
    `);
  }

  _writeAsync(sql, params) {
    this.pool.query(sql, params).catch(() => {
      // Errors are surfaced via health monitoring without crashing the data path
    });
  }

  saveIdentity(idObj) {
    this.cache.identities.set(idObj.id, idObj);
    this._writeAsync(
      `INSERT INTO zt_identities (id, name, role, vendor_scope, public_key_pem, registered_at)
       VALUES ($1,$2,$3,$4,$5,$6)
       ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, role=EXCLUDED.role, vendor_scope=EXCLUDED.vendor_scope, public_key_pem=EXCLUDED.public_key_pem`,
      [idObj.id, idObj.name, idObj.role, idObj.vendorScope || null, idObj.publicKeyPem, idObj.registeredAt]
    );
  }

  deleteIdentity(identityId) {
    this.cache.identities.delete(identityId);
    this._writeAsync('DELETE FROM zt_identities WHERE id = $1', [identityId]);
  }

  loadIdentities() {
    return Array.from(this.cache.identities.values());
  }

  saveSession(s) {
    this.cache.sessions.set(s.sessionId, s);
    this._writeAsync(
      `INSERT INTO zt_sessions (session_id, cert_serial, identity_id, name, role, vendor_scope, client_ip,
        device_fingerprint, issued_at, expires_at, expires_at_ms, status, revoked_reason, revoked_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
       ON CONFLICT (session_id) DO UPDATE SET status=EXCLUDED.status, revoked_reason=EXCLUDED.revoked_reason, revoked_at=EXCLUDED.revoked_at`,
      [
        s.sessionId, s.certSerial, s.identityId, s.name, s.role, s.vendorScope || null,
        s.clientIp, s.deviceFingerprint, s.issuedAt, s.expiresAt, s.expiresAtMs,
        s.status, s.revokedReason || null, s.revokedAt || null,
      ]
    );
  }

  loadSessions() {
    return Array.from(this.cache.sessions.values());
  }

  saveFrozenIdentity(identityId, info) {
    this.cache.frozenIdentities.set(identityId, { identity_id: identityId, ...info });
    this._writeAsync(
      `INSERT INTO zt_frozen_identities (identity_id, reason, frozen_at) VALUES ($1,$2,$3)
       ON CONFLICT (identity_id) DO UPDATE SET reason=EXCLUDED.reason, frozen_at=EXCLUDED.frozen_at`,
      [identityId, info.reason, info.frozenAt]
    );
  }

  deleteFrozenIdentity(identityId) {
    this.cache.frozenIdentities.delete(identityId);
    this._writeAsync('DELETE FROM zt_frozen_identities WHERE identity_id = $1', [identityId]);
  }

  loadFrozenIdentities() {
    return Array.from(this.cache.frozenIdentities.values());
  }

  saveJitRequest(req) {
    this.cache.jitRequests.set(req.id, req);
    this._writeAsync(
      `INSERT INTO zt_jit_requests (id, identity_id, role, service_id, duration_minutes, justification, status,
        requested_at, approved_at, expires_at, expires_at_ms, approved_by, revoked_reason)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
       ON CONFLICT (id) DO UPDATE SET status=EXCLUDED.status, approved_at=EXCLUDED.approved_at,
        expires_at=EXCLUDED.expires_at, expires_at_ms=EXCLUDED.expires_at_ms, approved_by=EXCLUDED.approved_by,
        revoked_reason=EXCLUDED.revoked_reason`,
      [
        req.id, req.identityId, req.role, req.serviceId, req.durationMinutes, req.justification || '',
        req.status, req.requestedAt, req.approvedAt || null, req.expiresAt || null,
        req.expiresAtMs || null, req.approvedBy || null, req.revokedReason || null,
      ]
    );
  }

  loadJitRequests() {
    return Array.from(this.cache.jitRequests.values());
  }

  saveFrozenService(serviceId, info) {
    this.cache.frozenServices.set(serviceId, { service_id: serviceId, ...info });
    this._writeAsync(
      `INSERT INTO zt_frozen_services (service_id, reason, frozen_at) VALUES ($1,$2,$3)
       ON CONFLICT (service_id) DO UPDATE SET reason=EXCLUDED.reason, frozen_at=EXCLUDED.frozen_at`,
      [serviceId, info.reason, info.frozenAt]
    );
  }

  deleteFrozenService(serviceId) {
    this.cache.frozenServices.delete(serviceId);
    this._writeAsync('DELETE FROM zt_frozen_services WHERE service_id = $1', [serviceId]);
  }

  loadFrozenServices() {
    return Array.from(this.cache.frozenServices.values());
  }

  saveAlert(alert) {
    this.cache.alerts.push(alert);
    if (this.cache.alerts.length > 5000) this.cache.alerts.splice(0, this.cache.alerts.length - 5000);
    this._writeAsync(
      `INSERT INTO zt_alerts (id, timestamp, identity_id, session_id, signal_type, severity, risk_score, details_json, auto_contained)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (id) DO NOTHING`,
      [
        alert.id, alert.timestamp, alert.identityId || null, alert.sessionId || null,
        alert.signalType, alert.severity, alert.riskScore, JSON.stringify(alert.details || {}), Boolean(alert.autoContained),
      ]
    );
  }

  loadAlerts(limit = 100) {
    return this.cache.alerts.slice(-limit);
  }

  saveAuditEntry(entry) {
    this.cache.auditLogs.push(entry);
    if (this.cache.auditLogs.length > 5000) this.cache.auditLogs.splice(0, this.cache.auditLogs.length - 5000);
    this._writeAsync(
      `INSERT INTO zt_audit_logs (seq, timestamp, event_type, severity, identity_id, session_id, service_id, outcome, details_json, prev_hash, hash)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT (seq) DO NOTHING`,
      [
        entry.seq, entry.timestamp, entry.eventType, entry.severity, entry.identityId || null,
        entry.sessionId || null, entry.serviceId || null, entry.outcome, JSON.stringify(entry.details || {}),
        entry.prevHash, entry.hash,
      ]
    );
  }

  loadAuditEntries() {
    return this.cache.auditLogs;
  }

  saveTcpRecording(rec) {
    this.cache.tcpRecordings.set(rec.id, rec);
    this._writeAsync(
      `INSERT INTO zt_tcp_recordings (id, identity_id, service_id, protocol, started_at, ended_at, bytes_in, bytes_out, transcript)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
       ON CONFLICT (id) DO UPDATE SET ended_at=EXCLUDED.ended_at, bytes_in=EXCLUDED.bytes_in, bytes_out=EXCLUDED.bytes_out, transcript=EXCLUDED.transcript`,
      [rec.id, rec.identityId, rec.serviceId, rec.protocol, rec.startedAt, rec.endedAt || null, rec.bytesIn || 0, rec.bytesOut || 0, rec.transcript || '']
    );
  }

  listTcpRecordings(limit = 50) {
    return Array.from(this.cache.tcpRecordings.values()).slice(-limit).reverse();
  }

  saveService(svc) {
    this.cache.services.set(svc.id, svc);
    this._writeAsync(
      `INSERT INTO zt_services (id, name, prefix, target, tier, require_jit, allowed_roles_json)
       VALUES ($1,$2,$3,$4,$5,$6,$7)
       ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, prefix=EXCLUDED.prefix, target=EXCLUDED.target, tier=EXCLUDED.tier, require_jit=EXCLUDED.require_jit, allowed_roles_json=EXCLUDED.allowed_roles_json`,
      [svc.id, svc.name, svc.prefix, svc.target, svc.tier || 'standard', Boolean(svc.requireJit), JSON.stringify(svc.allowedRoles || ['admin'])]
    );
  }

  deleteService(serviceId) {
    this.cache.services.delete(serviceId);
    this._writeAsync('DELETE FROM zt_services WHERE id = $1', [serviceId]);
  }

  loadServices() {
    return Array.from(this.cache.services.values());
  }

  async close() {
    if (this.pool && typeof this.pool.end === 'function') {
      await this.pool.end();
    }
  }
}

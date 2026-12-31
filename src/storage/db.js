import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

/**
 * Sovereign Persistent Storage Layer using Node.js built-in node:sqlite (Zero Dependencies).
 * Supports both on-disk persistence ('data/sovereign.db') and ':memory:' for isolated tests.
 */
export class SovereignStore {
  constructor(dbPath = 'data/sovereign.db') {
    this.dbPath = dbPath;
    if (dbPath && dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath || ':memory:');
    this.initSchema();
  }

  initSchema() {
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;
      PRAGMA synchronous = NORMAL;

      CREATE TABLE IF NOT EXISTS identities (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        role TEXT NOT NULL,
        vendor_scope TEXT,
        public_key_pem TEXT NOT NULL,
        registered_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sessions (
        session_id TEXT PRIMARY KEY,
        cert_serial TEXT NOT NULL,
        identity_id TEXT NOT NULL,
        name TEXT NOT NULL,
        role TEXT NOT NULL,
        vendor_scope TEXT,
        client_ip TEXT NOT NULL,
        device_fingerprint TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        status TEXT NOT NULL,
        revoked_reason TEXT,
        revoked_at TEXT
      );

      CREATE TABLE IF NOT EXISTS frozen_identities (
        identity_id TEXT PRIMARY KEY,
        reason TEXT NOT NULL,
        frozen_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS jit_requests (
        id TEXT PRIMARY KEY,
        identity_id TEXT NOT NULL,
        role TEXT NOT NULL,
        service_id TEXT NOT NULL,
        duration_minutes INTEGER NOT NULL,
        justification TEXT,
        status TEXT NOT NULL,
        requested_at TEXT NOT NULL,
        approved_at TEXT,
        expires_at TEXT,
        expires_at_ms INTEGER,
        approved_by TEXT,
        revoked_reason TEXT
      );

      CREATE TABLE IF NOT EXISTS frozen_services (
        service_id TEXT PRIMARY KEY,
        reason TEXT NOT NULL,
        frozen_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS alerts (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        identity_id TEXT,
        session_id TEXT,
        signal_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        details_json TEXT NOT NULL,
        auto_contained INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_logs (
        seq INTEGER PRIMARY KEY,
        timestamp TEXT NOT NULL,
        event_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        identity_id TEXT,
        session_id TEXT,
        service_id TEXT,
        outcome TEXT NOT NULL,
        details_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        hash TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS tcp_recordings (
        id TEXT PRIMARY KEY,
        identity_id TEXT NOT NULL,
        service_id TEXT NOT NULL,
        protocol TEXT NOT NULL,
        started_at TEXT NOT NULL,
        ended_at TEXT,
        bytes_in INTEGER NOT NULL DEFAULT 0,
        bytes_out INTEGER NOT NULL DEFAULT 0,
        transcript TEXT NOT NULL DEFAULT ''
      );

      CREATE TABLE IF NOT EXISTS services (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        prefix TEXT NOT NULL,
        target TEXT NOT NULL,
        tier TEXT NOT NULL,
        require_jit INTEGER NOT NULL,
        allowed_roles_json TEXT NOT NULL
      );
    `);
  }

  saveIdentity(idObj) {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO identities (id, name, role, vendor_scope, public_key_pem, registered_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(idObj.id, idObj.name, idObj.role, idObj.vendorScope || null, idObj.publicKeyPem, idObj.registeredAt);
  }

  deleteIdentity(identityId) {
    this.db.prepare('DELETE FROM identities WHERE id = ?').run(identityId);
  }

  loadIdentities() {
    return this.db.prepare('SELECT * FROM identities').all().map((r) => ({
      id: r.id,
      name: r.name,
      role: r.role,
      vendorScope: r.vendor_scope,
      publicKeyPem: r.public_key_pem,
      registeredAt: r.registered_at,
    }));
  }

  saveSession(s) {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO sessions
         (session_id, cert_serial, identity_id, name, role, vendor_scope, client_ip, device_fingerprint,
          issued_at, expires_at, expires_at_ms, status, revoked_reason, revoked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        s.sessionId,
        s.certSerial,
        s.identityId,
        s.name,
        s.role,
        s.vendorScope || null,
        s.clientIp,
        s.deviceFingerprint,
        s.issuedAt,
        s.expiresAt,
        s.expiresAtMs,
        s.status,
        s.revokedReason || null,
        s.revokedAt || null
      );
  }

  loadSessions() {
    return this.db.prepare('SELECT * FROM sessions').all().map((r) => ({
      sessionId: r.session_id,
      certSerial: r.cert_serial,
      identityId: r.identity_id,
      name: r.name,
      role: r.role,
      vendorScope: r.vendor_scope,
      clientIp: r.client_ip,
      deviceFingerprint: r.device_fingerprint,
      issuedAt: r.issued_at,
      expiresAt: r.expires_at,
      expiresAtMs: r.expires_at_ms,
      status: r.status,
      revokedReason: r.revoked_reason,
      revokedAt: r.revoked_at,
    }));
  }

  saveFrozenIdentity(identityId, info) {
    this.db
      .prepare('INSERT OR REPLACE INTO frozen_identities (identity_id, reason, frozen_at) VALUES (?, ?, ?)')
      .run(identityId, info.reason, info.frozenAt);
  }

  deleteFrozenIdentity(identityId) {
    this.db.prepare('DELETE FROM frozen_identities WHERE identity_id = ?').run(identityId);
  }

  loadFrozenIdentities() {
    return this.db.prepare('SELECT * FROM frozen_identities').all();
  }

  saveJitRequest(req) {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO jit_requests
         (id, identity_id, role, service_id, duration_minutes, justification, status,
          requested_at, approved_at, expires_at, expires_at_ms, approved_by, revoked_reason)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        req.id,
        req.identityId,
        req.role,
        req.serviceId,
        req.durationMinutes,
        req.justification || '',
        req.status,
        req.requestedAt,
        req.approvedAt || null,
        req.expiresAt || null,
        req.expiresAtMs || null,
        req.approvedBy || null,
        req.revokedReason || null
      );
  }

  loadJitRequests() {
    return this.db.prepare('SELECT * FROM jit_requests').all().map((r) => ({
      id: r.id,
      identityId: r.identity_id,
      role: r.role,
      serviceId: r.service_id,
      durationMinutes: r.duration_minutes,
      justification: r.justification,
      status: r.status,
      requestedAt: r.requested_at,
      approvedAt: r.approved_at,
      expiresAt: r.expires_at,
      expiresAtMs: r.expires_at_ms,
      approvedBy: r.approved_by,
      revokedReason: r.revoked_reason,
    }));
  }

  saveFrozenService(serviceId, info) {
    this.db
      .prepare('INSERT OR REPLACE INTO frozen_services (service_id, reason, frozen_at) VALUES (?, ?, ?)')
      .run(serviceId, info.reason, info.frozenAt);
  }

  deleteFrozenService(serviceId) {
    this.db.prepare('DELETE FROM frozen_services WHERE service_id = ?').run(serviceId);
  }

  loadFrozenServices() {
    return this.db.prepare('SELECT * FROM frozen_services').all();
  }

  saveAlert(alert) {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO alerts
         (id, timestamp, identity_id, session_id, signal_type, severity, risk_score, details_json, auto_contained)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        alert.id,
        alert.timestamp,
        alert.identityId || null,
        alert.sessionId || null,
        alert.signalType,
        alert.severity,
        alert.riskScore,
        JSON.stringify(alert.details || {}),
        alert.autoContained ? 1 : 0
      );
  }

  _safeJsonParse(raw, fallback) {
    try {
      return JSON.parse(raw);
    } catch {
      return fallback;
    }
  }

  loadAlerts(limit = 100) {
    return this.db
      .prepare('SELECT * FROM alerts ORDER BY rowid DESC LIMIT ?')
      .all(limit)
      .reverse()
      .map((r) => ({
        id: r.id,
        timestamp: r.timestamp,
        identityId: r.identity_id,
        sessionId: r.session_id,
        signalType: r.signal_type,
        severity: r.severity,
        riskScore: r.risk_score,
        details: this._safeJsonParse(r.details_json, {}),
        autoContained: Boolean(r.auto_contained),
      }));
  }

  saveAuditEntry(entry) {
    this.db
      .prepare(
        `INSERT INTO audit_logs
         (seq, timestamp, event_type, severity, identity_id, session_id, service_id, outcome, details_json, prev_hash, hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        entry.seq,
        entry.timestamp,
        entry.eventType,
        entry.severity,
        entry.identityId || null,
        entry.sessionId || null,
        entry.serviceId || null,
        entry.outcome,
        JSON.stringify(entry.details || {}),
        entry.prevHash,
        entry.hash
      );
  }

  loadAuditEntries() {
    return this.db.prepare('SELECT * FROM audit_logs ORDER BY seq ASC').all().map((r) => ({
      seq: r.seq,
      timestamp: r.timestamp,
      eventType: r.event_type,
      severity: r.severity,
      identityId: r.identity_id,
      sessionId: r.session_id,
      serviceId: r.service_id,
      outcome: r.outcome,
      details: this._safeJsonParse(r.details_json, {}),
      prevHash: r.prev_hash,
      hash: r.hash,
    }));
  }

  saveTcpRecording(rec) {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO tcp_recordings
         (id, identity_id, service_id, protocol, started_at, ended_at, bytes_in, bytes_out, transcript)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        rec.id,
        rec.identityId,
        rec.serviceId,
        rec.protocol,
        rec.startedAt,
        rec.endedAt || null,
        rec.bytesIn || 0,
        rec.bytesOut || 0,
        rec.transcript || ''
      );
  }

  listTcpRecordings(limit = 50) {
    return this.db
      .prepare('SELECT * FROM tcp_recordings ORDER BY started_at DESC LIMIT ?')
      .all(limit)
      .map((r) => ({
        id: r.id,
        identityId: r.identity_id,
        serviceId: r.service_id,
        protocol: r.protocol,
        startedAt: r.started_at,
        endedAt: r.ended_at,
        bytesIn: r.bytes_in,
        bytesOut: r.bytes_out,
        transcript: r.transcript,
      }));
  }

  saveService(svc) {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO services (id, name, prefix, target, tier, require_jit, allowed_roles_json)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        svc.id,
        svc.name,
        svc.prefix,
        svc.target,
        svc.tier || 'standard',
        svc.requireJit ? 1 : 0,
        JSON.stringify(svc.allowedRoles || ['admin'])
      );
  }

  deleteService(serviceId) {
    this.db.prepare('DELETE FROM services WHERE id = ?').run(serviceId);
  }

  loadServices() {
    return this.db.prepare('SELECT * FROM services').all().map((r) => ({
      id: r.id,
      name: r.name,
      prefix: r.prefix,
      target: r.target,
      tier: r.tier,
      requireJit: Boolean(r.require_jit),
      allowedRoles: JSON.parse(r.allowed_roles_json),
    }));
  }

  close() {
    this.db.close();
  }
}

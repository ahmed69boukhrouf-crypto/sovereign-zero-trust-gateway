import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Phase 4: Tamper-Evident Hash-Chained Audit Log & SIEM Exporter (JSON + RFC 5424 Syslog).
 * Every log entry hashes its content together with prevHash, making silent tampering detectable.
 */
export class TamperEvidentAuditLogger {
  constructor(filePath = null, store = null) {
    this.filePath = filePath;
    this.store = store;
    this.entries = [];
    this.lastHash = '0'.repeat(64);

    if (this.store) {
      this.entries = this.store.loadAuditEntries();
      if (this.entries.length > 0) {
        this.lastHash = this.entries[this.entries.length - 1].hash;
      }
    }

    if (this.filePath) {
      const dir = path.dirname(this.filePath);
      fs.mkdirSync(dir, { recursive: true });
    }
  }

  log({ eventType, severity = 'info', identityId = null, sessionId = null, serviceId = null, outcome = 'OK', details = {} }) {
    const seq = this.entries.length + 1;
    const timestamp = new Date().toISOString();
    const recordBody = {
      seq,
      timestamp,
      eventType,
      severity,
      identityId,
      sessionId,
      serviceId,
      outcome,
      details,
      prevHash: this.lastHash,
    };

    const hash = crypto
      .createHash('sha256')
      .update(JSON.stringify(recordBody))
      .digest('hex');

    const entry = { ...recordBody, hash };
    this.lastHash = hash;
    this.entries.push(entry);
    if (this.store) this.store.saveAuditEntry(entry);

    if (this.filePath) {
      try {
        fs.appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, 'utf8');
      } catch {
        // Keep in-memory chain intact even if disk write is restricted
      }
    }

    return entry;
  }

  /**
   * Verify cryptographic integrity of the entire audit chain.
   */
  verifyChain() {
    let expectedPrev = '0'.repeat(64);
    for (let i = 0; i < this.entries.length; i++) {
      const entry = this.entries[i];
      if (entry.prevHash !== expectedPrev) {
        return { valid: false, brokenAtSeq: entry.seq, reason: 'PREV_HASH_MISMATCH' };
      }
      const { hash, ...body } = entry;
      const recomputed = crypto.createHash('sha256').update(JSON.stringify(body)).digest('hex');
      if (recomputed !== hash) {
        return { valid: false, brokenAtSeq: entry.seq, reason: 'ENTRY_HASH_TAMPERED' };
      }
      expectedPrev = hash;
    }
    return { valid: true, totalEntries: this.entries.length, headHash: this.lastHash };
  }

  list(limit = 100) {
    return this.entries.slice(-limit).reverse();
  }

  /**
   * Export logs in SIEM-ready format: 'json' or 'syslog' (RFC 5424).
   */
  exportForSiem(format = 'json', limit = 200) {
    const slice = this.entries.slice(-limit);
    if (format === 'syslog') {
      const sevMap = { critical: 2, high: 3, medium: 4, low: 5, info: 6 };
      return slice
        .map((e) => {
          const pri = 10 * 8 + (sevMap[e.severity] ?? 6); // authpriv facility (10)
          return `<${pri}>1 ${e.timestamp} sovereign-zt-gateway control-plane - ${e.eventType} [zt seq="${e.seq}" outcome="${e.outcome}" identity="${e.identityId || '-'}" service="${e.serviceId || '-'}" hash="${e.hash.slice(0, 12)}"] ${JSON.stringify(e.details)}`;
        })
        .join('\n');
    }
    return JSON.stringify({ exportedAt: new Date().toISOString(), entries: slice }, null, 2);
  }
}

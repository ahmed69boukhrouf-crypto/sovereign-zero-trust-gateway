import crypto from 'node:crypto';

/**
 * Phase 2: Default-Deny Policy Engine (OPA-inspired), Just-In-Time (JIT) Access,
 * Vendor Isolation, and Egress Allowlist Controller.
 */
export class PolicyEngine {
  constructor(config, store = null) {
    this.config = config;
    this.store = store;
    // JIT access requests & grants: requestId -> record
    this.jitRequests = new Map();
    // Frozen service routes (Kill-Switch can isolate an entire compromised service/vendor route)
    this.frozenServices = new Map(); // serviceId -> { reason, frozenAt }

    if (this.store) {
      for (const req of this.store.loadJitRequests()) {
        this.jitRequests.set(req.id, req);
      }
      for (const fsRow of this.store.loadFrozenServices()) {
        this.frozenServices.set(fsRow.service_id, { reason: fsRow.reason, frozenAt: fsRow.frozen_at });
      }
    }
  }

  /**
   * Resolve which protected service matches the incoming request path (Longest-Prefix Match).
   */
  matchService(pathname) {
    const services = Object.values(this.config.services).sort(
      (a, b) => String(b.prefix || '').length - String(a.prefix || '').length
    );
    for (const service of services) {
      if (pathname === service.prefix || pathname.startsWith(`${service.prefix}/`)) {
        return service;
      }
    }
    return null;
  }

  /**
   * Request Just-In-Time (JIT) access to a restricted service.
   */
  requestJitAccess({ identityId, role, serviceId, durationMinutes = 15, justification = '' }) {
    const service = this.config.services[serviceId];
    if (!service) return { ok: false, error: 'UNKNOWN_SERVICE' };
    if (!service.allowedRoles.includes(role)) {
      return { ok: false, error: 'ROLE_NOT_ELIGIBLE_FOR_SERVICE' };
    }

    const cappedMinutes = Math.min(Math.max(Number(durationMinutes) || 15, 1), 120);
    const id = `jit_${crypto.randomBytes(8).toString('hex')}`;
    const record = {
      id,
      identityId,
      role,
      serviceId,
      durationMinutes: cappedMinutes,
      justification,
      status: 'pending',
      requestedAt: new Date().toISOString(),
      approvedAt: null,
      expiresAt: null,
      expiresAtMs: null,
      approvedBy: null,
    };
    this.jitRequests.set(id, record);
    if (this.store) this.store.saveJitRequest(record);
    return { ok: true, request: record };
  }

  /**
   * Approve or deny a pending JIT request.
   * Enforces No Self-Approval and optional Four-Eyes (Dual-Control) for critical services.
   */
  decideJitRequest(requestId, { approve, decidedBy = 'admin', durationMsOverride = null }) {
    const req = this.jitRequests.get(requestId);
    if (!req) return { ok: false, error: 'JIT_REQUEST_NOT_FOUND' };
    if (req.status !== 'pending' && req.status !== 'pending_second_approval') {
      return { ok: false, error: 'JIT_ALREADY_DECIDED' };
    }
    if (approve && decidedBy === req.identityId) {
      return { ok: false, error: 'SELF_APPROVAL_FORBIDDEN' };
    }

    if (!approve) {
      req.status = 'denied';
      req.approvedBy = decidedBy;
      req.decidedAt = new Date().toISOString();
      if (this.store) this.store.saveJitRequest(req);
      return { ok: true, request: req };
    }

    const service = this.config.services[req.serviceId];
    const requireDual = Boolean(this.config.requireDualControlForCritical && service?.tier === 'critical');

    if (requireDual && req.status === 'pending') {
      req.status = 'pending_second_approval';
      req.firstApprovedBy = decidedBy;
      req.firstApprovedAt = new Date().toISOString();
      if (this.store) this.store.saveJitRequest(req);
      return { ok: true, request: req, awaitingSecondApprover: true };
    }

    if (requireDual && req.status === 'pending_second_approval') {
      if (decidedBy === req.firstApprovedBy) {
        return { ok: false, error: 'DUAL_CONTROL_REQUIRES_SECOND_ADMIN' };
      }
    }

    const now = Date.now();
    const minDurationMs = 60_000;
    const maxDurationMs = 120 * 60_000;
    let durationMs = req.durationMinutes * 60 * 1000;
    if (durationMsOverride !== null && durationMsOverride !== undefined) {
      const parsed = Number(durationMsOverride);
      if (Number.isFinite(parsed)) {
        durationMs = Math.min(Math.max(parsed, minDurationMs), maxDurationMs);
      }
    }
    req.status = 'approved';
    req.approvedBy = req.firstApprovedBy ? `${req.firstApprovedBy},${decidedBy}` : decidedBy;
    req.approvedAt = new Date(now).toISOString();
    req.expiresAtMs = now + durationMs;
    req.expiresAt = new Date(req.expiresAtMs).toISOString();
    if (this.store) this.store.saveJitRequest(req);
    return { ok: true, request: req };
  }

  /**
   * Check whether an identity currently holds an active, unexpired JIT grant for a service.
   */
  hasActiveJitGrant(identityId, serviceId) {
    const now = Date.now();
    for (const req of this.jitRequests.values()) {
      if (req.identityId === identityId && req.serviceId === serviceId && req.status === 'approved') {
        if (now <= req.expiresAtMs) {
          return { active: true, grant: req };
        }
        req.status = 'expired';
        if (this.store) this.store.saveJitRequest(req);
      }
    }
    return { active: false, grant: null };
  }

  /**
   * Revoke all active JIT grants for an identity (called by Kill-Switch).
   */
  revokeJitForIdentity(identityId, reason = 'kill_switch') {
    let count = 0;
    for (const req of this.jitRequests.values()) {
      if (
        req.identityId === identityId &&
        (req.status === 'approved' || req.status === 'pending' || req.status === 'pending_second_approval')
      ) {
        req.status = 'revoked';
        req.revokedReason = reason;
        if (this.store) this.store.saveJitRequest(req);
        count++;
      }
    }
    return count;
  }

  /**
   * Freeze / isolate a specific service or vendor route immediately.
   */
  freezeService(serviceId, reason = 'manual_isolation') {
    if (!this.config.services[serviceId]) return false;
    const info = { reason, frozenAt: new Date().toISOString() };
    this.frozenServices.set(serviceId, info);
    if (this.store) this.store.saveFrozenService(serviceId, info);
    return true;
  }

  unfreezeService(serviceId) {
    if (this.store) this.store.deleteFrozenService(serviceId);
    return this.frozenServices.delete(serviceId);
  }

  /**
   * Core Default-Deny Policy Evaluation (Micro-segmentation + Vendor Isolation + JIT).
   */
  evaluateAccess({ identity, service, method, pathname }) {
    // 1. Default Deny if no service matched
    if (!service) {
      return { allow: false, reason: 'DEFAULT_DENY_UNKNOWN_SERVICE' };
    }

    // 2. Service-level isolation (Kill-Switch)
    if (this.frozenServices.has(service.id)) {
      return {
        allow: false,
        reason: `SERVICE_ISOLATED:${this.frozenServices.get(service.id).reason}`,
      };
    }

    // 3. Role allowlist check
    if (!service.allowedRoles.includes(identity.role)) {
      return { allow: false, reason: 'ROLE_DENIED_BY_SEGMENTATION' };
    }

    // 4. Vendor Isolation: vendor identities may ONLY access their assigned vendorScope service
    if (identity.role === 'vendor') {
      if (!identity.vendorScope || identity.vendorScope !== service.id) {
        return { allow: false, reason: 'VENDOR_ISOLATION_VIOLATION' };
      }
      // Vendors cannot execute destructive DELETE operations
      if (method === 'DELETE') {
        return { allow: false, reason: 'VENDOR_METHOD_NOT_ALLOWED' };
      }
    }

    // 5. Just-In-Time (JIT) enforcement for critical / vendor-isolated services
    if (service.requireJit) {
      const jit = this.hasActiveJitGrant(identity.sub, service.id);
      if (!jit.active) {
        return { allow: false, reason: 'JIT_GRANT_REQUIRED' };
      }
    }

    return { allow: true, reason: 'POLICY_ALLOWED', serviceId: service.id, pathname };
  }

  /**
   * Egress Filtering: verify if an internal service is allowed to contact a target external host.
   */
  evaluateEgress(targetHost) {
    const normalized = String(targetHost || '').trim().toLowerCase();
    if (!normalized || /[/?#@\s]/.test(normalized)) {
      return {
        allow: false,
        targetHost: normalized,
        reason: 'EGRESS_INVALID_HOST',
      };
    }
    const isIpOrLocalhost = (h) =>
      h === 'localhost' || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h) || h.includes(':');

    const allowed = this.config.egressAllowlist.some((entry) => {
      const e = String(entry || '').trim().toLowerCase();
      if (!e) return false;
      if (normalized === e) return true;
      if (isIpOrLocalhost(e) || isIpOrLocalhost(normalized)) return false;
      return normalized.endsWith(`.${e}`);
    });
    return {
      allow: allowed,
      targetHost: normalized,
      reason: allowed ? 'EGRESS_ALLOWLISTED' : 'EGRESS_BLOCKED_DEFAULT_DENY',
    };
  }

  listJitRequests() {
    const now = Date.now();
    return Array.from(this.jitRequests.values()).map((r) => {
      if (r.status === 'approved' && r.expiresAtMs && now > r.expiresAtMs) {
        r.status = 'expired';
        if (this.store) this.store.saveJitRequest(r);
      }
      return { ...r };
    });
  }

  listFrozenServices() {
    return Array.from(this.frozenServices.entries()).map(([serviceId, info]) => ({
      serviceId,
      ...info,
    }));
  }
}

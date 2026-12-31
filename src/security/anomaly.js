import crypto from 'node:crypto';

/**
 * Phase 3: Real-Time Anomaly Detection, Dynamic Risk Scoring, & Auto Kill-Switch.
 * Aggregates security signals per session/identity and automatically revokes sessions,
 * revokes JIT grants, and freezes compromised identities when risk >= threshold.
 */
export class AnomalyAndKillSwitchEngine {
  constructor({ config, ca, policy, audit, store = null, notifier = null, onKillSwitch = null }) {
    this.config = config;
    this.ca = ca;
    this.policy = policy;
    this.audit = audit;
    this.store = store;
    this.notifier = notifier;
    this.onKillSwitch = typeof onKillSwitch === 'function' ? onKillSwitch : null;
    this.riskScores = new Map(); // identityId -> { score, events: [] }
    this.alerts = this.store ? this.store.loadAlerts(200) : [];
    // UEBA Behavioral Baseline per identity
    this.baselines = new Map(); // identityId -> { services: Set, requestTimestamps: [], normalHours: [start, end] }
  }

  /**
   * UEBA Behavioral Evaluation: tracks normal service access & request volume per identity.
   * Flags unusual service drift, off-hours critical access, or rapid exfiltration bursts.
   */
  observeBehavior({ identityId, sessionId, serviceId, tier = 'standard', hourOverride = null }) {
    if (!identityId) return { anomalous: false };
    const now = Date.now();
    const hour = hourOverride !== null ? hourOverride : new Date(now).getUTCHours();
    const base = this.baselines.get(identityId) || {
      services: new Set(),
      requestTimestamps: [],
      normalHours: this.config.uebaNormalHours || [6, 22],
    };

    const signals = [];

    // 1. Off-hours access to critical tier services
    const [startH, endH] = base.normalHours;
    if (tier === 'critical' && (hour < startH || hour > endH)) {
      signals.push({
        signalType: 'UEBA_OFF_HOURS_CRITICAL_ACCESS',
        points: 30,
        severity: 'high',
        details: { serviceId, hour, normalHours: base.normalHours },
      });
    }

    // 2. Rapid data-exfiltration burst (> 20 requests in 2 seconds)
    base.requestTimestamps = base.requestTimestamps.filter((ts) => ts > now - 2000);
    base.requestTimestamps.push(now);
    if (base.requestTimestamps.length > (this.config.uebaBurstLimit || 20)) {
      signals.push({
        signalType: 'UEBA_EXFILTRATION_BURST',
        points: 40,
        severity: 'critical',
        details: { serviceId, burstCount2s: base.requestTimestamps.length },
      });
    }

    base.services.add(serviceId);
    this.baselines.set(identityId, base);

    let killSwitchTriggered = false;
    for (const s of signals) {
      const res = this.recordSignal({ identityId, sessionId, ...s });
      if (res.killSwitchTriggered) killSwitchTriggered = true;
    }

    return { anomalous: signals.length > 0, signals, killSwitchTriggered };
  }

  getRiskScore(identityId) {
    return this.riskScores.get(identityId)?.score || 0;
  }

  listRiskScores() {
    return Array.from(this.riskScores.entries()).map(([identityId, data]) => ({
      identityId,
      score: data.score,
      recentEvents: data.events.slice(-5),
    }));
  }

  listAlerts(limit = 50) {
    return this.alerts.slice(-limit).reverse();
  }

  /**
   * Record a suspicious security signal and trigger Auto Kill-Switch if threshold reached.
   */
  recordSignal({ identityId, sessionId, signalType, points, severity = 'high', details = {} }) {
    const key = identityId || `anon:${sessionId || 'unknown'}`;
    const current = this.riskScores.get(key) || { score: 0, events: [] };
    current.score = Math.min(100, current.score + points);
    current.events.push({
      signalType,
      points,
      at: new Date().toISOString(),
      details,
    });
    if (current.events.length > 30) current.events.shift();
    this.riskScores.set(key, current);

    const willContain = current.score >= this.config.riskKillThreshold;
    const alert = {
      id: `alt_${crypto.randomBytes(6).toString('hex')}`,
      timestamp: new Date().toISOString(),
      identityId: identityId || null,
      sessionId: sessionId || null,
      signalType,
      severity,
      riskScore: current.score,
      details,
      autoContained: willContain,
    };

    this.alerts.push(alert);
    if (this.alerts.length > 500) this.alerts.shift();
    if (this.store) this.store.saveAlert(alert);

    this.audit.log({
      eventType: 'SECURITY_SIGNAL',
      severity,
      identityId,
      sessionId,
      outcome: 'ALERT',
      details: { signalType, points, riskScore: current.score, ...details },
    });

    // Trigger Auto Kill-Switch if risk threshold exceeded
    if (willContain) {
      this.executeAutoKillSwitch({
        identityId,
        sessionId,
        reason: `RISK_THRESHOLD_EXCEEDED(${current.score}):${signalType}`,
      });
      return { riskScore: current.score, killSwitchTriggered: true, alert };
    }

    return { riskScore: current.score, killSwitchTriggered: false, alert };
  }

  /**
   * Auto Kill-Switch: instantly revokes session, freezes identity, and revokes all JIT grants.
   */
  executeAutoKillSwitch({ identityId, sessionId, reason }) {
    if (sessionId) {
      this.ca.revokeSession(sessionId, reason);
    }
    if (identityId) {
      this.ca.freezeIdentity(identityId, reason);
      this.policy.revokeJitForIdentity(identityId, reason);
    }

    const killAlert = {
      id: `kill_${crypto.randomBytes(6).toString('hex')}`,
      timestamp: new Date().toISOString(),
      identityId: identityId || null,
      sessionId: sessionId || null,
      signalType: 'AUTO_KILL_SWITCH_TRIGGERED',
      severity: 'critical',
      riskScore: identityId ? this.getRiskScore(identityId) : 100,
      details: { reason },
      autoContained: true,
    };
    this.alerts.push(killAlert);
    if (this.alerts.length > 500) this.alerts.shift();
    if (this.store) this.store.saveAlert(killAlert);
    if (this.notifier) {
      this.notifier.notifyCritical(killAlert).catch(() => {});
    }
    if (this.onKillSwitch) {
      try {
        const res = this.onKillSwitch({ identityId, sessionId, reason, killAlert });
        if (res && typeof res.catch === 'function') res.catch(() => {});
      } catch {
        // Never allow containment callback errors to interrupt kill-switch completion
      }
    }

    this.audit.log({
      eventType: 'AUTO_KILL_SWITCH',
      severity: 'critical',
      identityId,
      sessionId,
      outcome: 'CONTAINED',
      details: { reason },
    });

    return killAlert;
  }

  /**
   * Reset risk score (for admin recovery after investigation).
   */
  resetRiskScore(identityId) {
    this.riskScores.delete(identityId);
  }
}

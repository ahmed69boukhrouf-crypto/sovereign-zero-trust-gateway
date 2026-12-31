/**
 * 24/7 Real-Time Critical Alert Notifier (Zero Dependencies).
 * Dispatches instant JSON alerts to Webhook / Slack / Discord / Telegram Bot API
 * whenever Auto Kill-Switch or a critical security event fires.
 */
export class RealTimeAlertNotifier {
  constructor({ webhookUrl = process.env.ZT_ALERT_WEBHOOK_URL || null } = {}) {
    this.webhookUrl = webhookUrl;
    this.sentCount = 0;
  }

  async notifyCritical(alert) {
    if (!this.webhookUrl) return { sent: false, reason: 'NO_WEBHOOK_CONFIGURED' };

    let parsedUrl;
    try {
      parsedUrl = new URL(this.webhookUrl);
    } catch {
      return { sent: false, reason: 'INVALID_WEBHOOK_URL' };
    }
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return { sent: false, reason: 'INVALID_WEBHOOK_SCHEME' };
    }

    const payload = {
      text: `[Sovereign Zero-Trust CRITICAL] ${alert.signalType} | identity=${alert.identityId || 'anon'} | risk=${alert.riskScore}/100 | autoContained=${Boolean(alert.autoContained)}`,
      alert,
      timestamp: new Date().toISOString(),
    };

    try {
      const res = await fetch(this.webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(5000),
      });
      if (res.ok) this.sentCount++;
      return { sent: res.ok, status: res.status };
    } catch (err) {
      return { sent: false, error: err.message };
    }
  }
}

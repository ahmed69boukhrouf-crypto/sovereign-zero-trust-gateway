import path from 'node:path';

/**
 * v1.3.0: Kubernetes API Guard (Protocol-Aware K8s Control Plane Protection).
 * Blocks high-risk kubectl / K8s REST operations unless explicitly authorized by admin + JIT:
 * - Deleting namespaces (DELETE /api/v1/namespaces/*)
 * - Exec / attach / portforward into pods
 * - Reading cluster-wide or namespace-scoped secrets
 * - Mutating clusterroles, clusterrolebindings, roles, or rolebindings
 */

function normalizeK8sPath(k8sPath) {
  let s = String(k8sPath || '').split('?')[0];
  for (let i = 0; i < 3; i++) {
    try {
      const dec = decodeURIComponent(s);
      if (dec === s) break;
      s = dec;
    } catch {
      break;
    }
  }
  let norm = path.posix.normalize(s.replace(/\/+/g, '/'));
  while (norm.length > 1 && norm.endsWith('/')) {
    norm = norm.slice(0, -1);
  }
  return norm;
}

const K8S_HIGH_RISK_RULES = [
  {
    id: 'K8S-GUARD-DEL-NS',
    category: 'DELETE_NAMESPACE',
    severity: 'critical',
    riskPoints: 60,
    match: (method, p) => method === 'DELETE' && /^\/api\/v1\/namespaces\/[^/]+$/i.test(p),
  },
  {
    id: 'K8S-GUARD-POD-EXEC',
    category: 'POD_EXEC',
    severity: 'high',
    riskPoints: 40,
    match: (method, p) => (method === 'POST' || method === 'GET') && /\/pods\/[^/]+\/exec\b/i.test(p),
  },
  {
    id: 'K8S-GUARD-POD-ATTACH',
    category: 'POD_ATTACH_PORTFORWARD',
    severity: 'high',
    riskPoints: 40,
    match: (method, p) =>
      (method === 'POST' || method === 'GET') && /\/pods\/[^/]+\/(?:attach|portforward)\b/i.test(p),
  },
  {
    id: 'K8S-GUARD-SECRETS-DUMP',
    category: 'CLUSTER_SECRETS_READ',
    severity: 'critical',
    riskPoints: 50,
    match: (method, p) =>
      method === 'GET' &&
      (/^\/api\/v1\/secrets(?:\/[^/]+)?$/i.test(p) ||
        /^\/api\/v1\/namespaces\/[^/]+\/secrets(?:\/[^/]+)?$/i.test(p)),
  },
  {
    id: 'K8S-GUARD-RBAC-ESCALATION',
    category: 'CLUSTER_ADMIN_BINDING',
    severity: 'critical',
    riskPoints: 65,
    match: (method, p) =>
      (method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE') &&
      /\/(?:clusterrolebindings|clusterroles|rolebindings|roles)\b/i.test(p),
  },
];

export class KubernetesApiGuard {
  /**
   * Evaluate a Kubernetes API request forwarded through the Zero-Trust Gateway.
   * Only 'admin' role may execute high-risk K8s operations; all other roles are blocked.
   */
  inspect({ method, k8sPath, role }) {
    const cleanPath = normalizeK8sPath(k8sPath);
    for (const rule of K8S_HIGH_RISK_RULES) {
      if (rule.match(method.toUpperCase(), cleanPath)) {
        if (role !== 'admin') {
          return {
            blocked: true,
            ruleId: rule.id,
            category: rule.category,
            severity: rule.severity,
            riskPoints: rule.riskPoints,
            k8sPath: cleanPath,
          };
        }
      }
    }
    return { blocked: false, riskPoints: 0 };
  }
}

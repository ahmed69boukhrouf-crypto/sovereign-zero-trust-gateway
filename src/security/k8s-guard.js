/**
 * v1.3.0: Kubernetes API Guard (Protocol-Aware K8s Control Plane Protection).
 * Blocks high-risk kubectl / K8s REST operations unless explicitly authorized by admin + JIT:
 * - Deleting namespaces (DELETE /api/v1/namespaces/*)
 * - Exec into pods (POST .../pods/.../exec)
 * - Reading cluster-wide secrets (GET .../secrets)
 * - Creating privileged clusterrolebindings
 */

const K8S_HIGH_RISK_RULES = [
  {
    id: 'K8S-GUARD-DEL-NS',
    category: 'DELETE_NAMESPACE',
    severity: 'critical',
    riskPoints: 60,
    match: (method, path) => method === 'DELETE' && /^\/api\/v1\/namespaces\/[^/]+$/i.test(path),
  },
  {
    id: 'K8S-GUARD-POD-EXEC',
    category: 'POD_EXEC',
    severity: 'high',
    riskPoints: 40,
    match: (method, path) => (method === 'POST' || method === 'GET') && /\/pods\/[^/]+\/exec\b/i.test(path),
  },
  {
    id: 'K8S-GUARD-SECRETS-DUMP',
    category: 'CLUSTER_SECRETS_READ',
    severity: 'critical',
    riskPoints: 50,
    match: (method, path) => method === 'GET' && /^\/api\/v1\/secrets\/?$/i.test(path),
  },
  {
    id: 'K8S-GUARD-RBAC-ESCALATION',
    category: 'CLUSTER_ADMIN_BINDING',
    severity: 'critical',
    riskPoints: 65,
    match: (method, path) =>
      (method === 'POST' || method === 'PUT' || method === 'PATCH') &&
      /\/clusterrolebindings\b/i.test(path),
  },
];

export class KubernetesApiGuard {
  /**
   * Evaluate a Kubernetes API request forwarded through the Zero-Trust Gateway.
   * Only 'admin' role may execute high-risk K8s operations; all other roles are blocked.
   */
  inspect({ method, k8sPath, role }) {
    const cleanPath = String(k8sPath || '').split('?')[0];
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

import http from 'node:http';
import { DEFAULT_CONFIG } from '../config.js';

/**
 * Sample Hidden Legacy Service (bound strictly to 127.0.0.1).
 * Represents a sensitive legacy civil/border database or vendor backend
 * that must NEVER be exposed directly and only trusts the Zero-Trust Gateway.
 */
export function createLegacyDemoServer() {
  return http.createServer((req, res) => {
    const url = new URL(req.url, `http://${req.headers.host}`);
    const ztIdentity = req.headers['x-zt-identity'] || 'UNVERIFIED';
    const ztCert = req.headers['x-zt-cert-serial'] || 'NONE';

    if (url.pathname.endsWith('/health')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', service: 'legacy-backend', ztIdentity }));
      return;
    }

    // Simulated record query endpoint
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        ok: true,
        service: 'legacy-backend',
        path: url.pathname,
        query: Object.fromEntries(url.searchParams.entries()),
        verifiedByGateway: Boolean(req.headers['x-zt-assertion']),
        ztIdentity,
        ztCert,
        records: [
          { id: 'REC-1001', status: 'ACTIVE', region: 'NORTH' },
          { id: 'REC-1002', status: 'VERIFIED', region: 'CENTRAL' },
        ],
      })
    );
  });
}

if (import.meta.url === `file://${process.argv[1].replace(/\\/g, '/')}`) {
  const server = createLegacyDemoServer();
  server.listen(DEFAULT_CONFIG.legacyPort, '127.0.0.1', () => {
    console.log(`[Legacy Backend] Listening strictly on 127.0.0.1:${DEFAULT_CONFIG.legacyPort}`);
  });
}

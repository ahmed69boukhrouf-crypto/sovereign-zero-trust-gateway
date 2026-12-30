import cluster from 'node:cluster';
import os from 'node:os';
import { DEFAULT_CONFIG } from './config.js';
import { createZeroTrustGateway } from './gateway/server.js';
import { createLegacyDemoServer } from './legacy/demo-service.js';

const WORKERS = Number(process.env.ZT_WORKERS || Math.min(os.cpus().length, 4));

if (cluster.isPrimary) {
  console.log(`[Sovereign Cluster] Primary PID ${process.pid} starting ${WORKERS} workers...`);

  // Start single shared hidden legacy backend on primary
  const legacyServer = createLegacyDemoServer();
  legacyServer.listen(DEFAULT_CONFIG.legacyPort, '127.0.0.1', () => {
    console.log(`[Hidden Legacy Backend] Listening on 127.0.0.1:${DEFAULT_CONFIG.legacyPort}`);
  });

  for (let i = 0; i < WORKERS; i++) {
    cluster.fork();
  }

  cluster.on('exit', (worker, code) => {
    console.warn(`[Sovereign Cluster] Worker ${worker.process.pid} exited (code=${code}); restarting...`);
    cluster.fork();
  });
} else {
  const useTls = process.env.ZT_TLS === '1' || process.env.ZT_TLS === 'true';
  const gw = createZeroTrustGateway({
    ...DEFAULT_CONFIG,
    dbPath: process.env.ZT_DB_PATH || 'data/sovereign.db',
    caKeyPath: process.env.ZT_CA_KEY_PATH || 'data/ca-key.enc.json',
    tls: useTls,
  });

  gw.server.listen(DEFAULT_CONFIG.gatewayPort, DEFAULT_CONFIG.gatewayHost, () => {
    const proto = useTls ? 'https' : 'http';
    console.log(
      `[Worker ${process.pid}] Sovereign Zero-Trust Gateway on ${proto}://${DEFAULT_CONFIG.gatewayHost}:${DEFAULT_CONFIG.gatewayPort}`
    );
  });

  if (gw.adminServer && process.env.ZT_ADMIN_PORT) {
    const adminHost = process.env.ZT_ADMIN_HOST || '127.0.0.1';
    const adminPort = Number(process.env.ZT_ADMIN_PORT);
    gw.adminServer.listen(adminPort, adminHost, () => {
      const proto = useTls ? 'https' : 'http';
      console.log(`[Worker ${process.pid}] Isolated Management Plane on ${proto}://${adminHost}:${adminPort}/dashboard`);
    });
  }
}

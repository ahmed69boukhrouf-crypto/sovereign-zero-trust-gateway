import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const OUT_DIR = path.join(ROOT, 'dist', 'sovereign-zt-offline-bundle');

function copyRecursive(src, dest) {
  const stat = fs.statSync(src);
  if (stat.isDirectory()) {
    fs.mkdirSync(dest, { recursive: true });
    for (const entry of fs.readdirSync(src)) {
      copyRecursive(path.join(src, entry), path.join(dest, entry));
    }
  } else {
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(src, dest);
  }
}

function walkFiles(dir, base = dir) {
  let files = [];
  for (const entry of fs.readdirSync(dir)) {
    const full = path.join(dir, entry);
    if (fs.statSync(full).isDirectory()) {
      files = files.concat(walkFiles(full, base));
    } else {
      files.push(path.relative(base, full).replace(/\\/g, '/'));
    }
  }
  return files.sort((a, b) => a.localeCompare(b));
}

function buildOfflineBundle() {
  fs.rmSync(OUT_DIR, { recursive: true, force: true });
  fs.mkdirSync(OUT_DIR, { recursive: true });

  // Copy core runtime files (zero external npm dependencies!)
  copyRecursive(path.join(ROOT, 'package.json'), path.join(OUT_DIR, 'package.json'));
  copyRecursive(path.join(ROOT, 'src'), path.join(OUT_DIR, 'src'));
  copyRecursive(path.join(ROOT, 'docs'), path.join(OUT_DIR, 'docs'));

  // Write Windows offline launcher
  fs.writeFileSync(
    path.join(OUT_DIR, 'start-sovereign.ps1'),
    `$ErrorActionPreference = "Stop"
if (-not $env:ZT_ADMIN_KEY) { $env:ZT_ADMIN_KEY = "CHANGE-ME-BEFORE-PRODUCTION" }
if (-not $env:ZT_PORT) { $env:ZT_PORT = "8443" }
Write-Host "Starting Sovereign Zero-Trust Gateway (Offline Bundle)..."
node src/index.js
`,
    'utf8'
  );

  // Write Linux offline launcher
  fs.writeFileSync(
    path.join(OUT_DIR, 'start-sovereign.sh'),
    `#!/usr/bin/env sh
set -eu
export ZT_ADMIN_KEY="\${ZT_ADMIN_KEY:-CHANGE-ME-BEFORE-PRODUCTION}"
export ZT_PORT="\${ZT_PORT:-8443}"
exec node src/index.js
`,
    'utf8'
  );

  // Write Linux systemd unit for sovereign air-gapped servers
  fs.writeFileSync(
    path.join(OUT_DIR, 'sovereign-zt.service'),
    `[Unit]
Description=Sovereign Zero-Trust & Auto Kill-Switch Gateway
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/sovereign-zt
Environment=ZT_HOST=0.0.0.0
Environment=ZT_PORT=8443
Environment=ZT_ADMIN_KEY=REPLACE_WITH_STRONG_SECRET
Environment=ZT_AUDIT_LOG=/var/log/sovereign-zt/audit.jsonl
ExecStart=/usr/bin/node /opt/sovereign-zt/src/index.js
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/log/sovereign-zt

[Install]
WantedBy=multi-user.target
`,
    'utf8'
  );

  // Generate SHA-256 integrity manifest for Air-Gapped verification
  const files = walkFiles(OUT_DIR);
  const manifestLines = files.map((rel) => {
    const content = fs.readFileSync(path.join(OUT_DIR, rel));
    const hash = crypto.createHash('sha256').update(content).digest('hex');
    return `${hash}  ${rel}`;
  });
  fs.writeFileSync(path.join(OUT_DIR, 'MANIFEST.sha256'), `${manifestLines.join('\n')}\n`, 'utf8');

  console.log('=== Sovereign Offline Bundle Built ===');
  console.log(`Output: ${OUT_DIR}`);
  console.log(`Files packaged: ${files.length} (+ MANIFEST.sha256)`);
}

buildOfflineBundle();

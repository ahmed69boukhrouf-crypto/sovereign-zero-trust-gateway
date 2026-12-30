import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

/**
 * Generates an official CycloneDX 1.5 JSON SBOM (Software Bill of Materials)
 * covering both Node.js Control Plane and Go Data Plane dependencies.
 */
function generateCycloneDxSbom() {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const components = [];

  // 1. Node.js dependencies from package-lock.json
  const lockPath = path.join(ROOT, 'package-lock.json');
  if (fs.existsSync(lockPath)) {
    const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    for (const [pkgPath, meta] of Object.entries(lock.packages || {})) {
      if (!pkgPath || !meta.version) continue;
      const name = pkgPath.replace(/^node_modules\//, '');
      components.push({
        type: 'library',
        name,
        version: meta.version,
        purl: `pkg:npm/${name}@${meta.version}`,
        hashes: meta.integrity ? [{ alg: 'SHA-512', content: meta.integrity }] : [],
      });
    }
  }

  // 2. Go Data Plane modules from go-dataplane/go.mod
  const goModPath = path.join(ROOT, 'go-dataplane', 'go.mod');
  if (fs.existsSync(goModPath)) {
    const goMod = fs.readFileSync(goModPath, 'utf8');
    for (const line of goMod.split('\n')) {
      const m = line.trim().match(/^([a-zA-Z0-9.\-_\/]+)\s+(v[0-9]+\.[0-9]+\.[0-9]+[^\s]*)/);
      if (m) {
        components.push({
          type: 'library',
          name: m[1],
          version: m[2],
          purl: `pkg:golang/${m[1]}@${m[2]}`,
        });
      }
    }
  }

  const sbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        type: 'application',
        name: pkg.name,
        version: pkg.version,
        description: pkg.description,
      },
    },
    components,
  };

  const outDir = path.join(ROOT, 'reports');
  fs.mkdirSync(outDir, { recursive: true });
  const outPath = path.join(outDir, 'sbom.cyclonedx.json');
  fs.writeFileSync(outPath, JSON.stringify(sbom, null, 2), 'utf8');

  console.log(`=== CycloneDX 1.5 SBOM Generated ===`);
  console.log(`Output: ${outPath}`);
  console.log(`Total components inventoried: ${components.length}`);
}

generateCycloneDxSbom();

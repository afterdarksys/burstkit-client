// Threats: prevent accidental private-source disclosure and dependency/lifecycle execution.
export const MIRROR_URL = 'https://github.com/afterdarksys/burstkit-client';
export const PACKAGE_FILES = Object.freeze([
  'package.json', 'README.md', 'LICENSE', 'NOTICE', 'sbom.json',
  'index.mjs', 'transport.mjs', 'session.mjs', 'native.mjs', 'app.mjs',
  'errors.mjs', 'store.mjs', 'objects.mjs', 'schema.mjs', 'contract.mjs',
  'index.d.ts', 'transport.d.ts', 'session.d.ts', 'native.d.ts', 'app.d.ts',
  'operations.d.ts', 'schemas.d.ts',
]);
export const MAX_PACKED_BYTES = 256 * 1024;
export const MAX_UNPACKED_BYTES = 1024 * 1024;
export function versionOK(version) {
  // No prerelease/build metadata until a dist-tag policy is agreed.
  return typeof version === 'string' && /^0\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/.test(version) && version.trim() === version;
}

export function checkManifest(pkg) {
  if (pkg.name !== '@burstkit/client' || !versionOK(pkg.version) || 'private' in pkg)
    throw new Error('Expected public @burstkit/client with 0.x semver');
  const allowed = ['name', 'version', 'type', 'engines', 'exports', 'files', 'license',
    'repository', 'description', 'keywords', 'homepage', 'bugs', 'sideEffects'];
  for (const key of Object.keys(pkg))
    if (!allowed.includes(key)) throw new Error(`Forbidden package field: ${key}`);
  if (JSON.stringify(pkg.files) !== JSON.stringify(PACKAGE_FILES)) throw new Error('Package files must match the exact allowlist');
}

// Confirmed 2026-12-08 by the owner: MIT (release/LICENSE).
export const LICENSE_ID = 'MIT';

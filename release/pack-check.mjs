// Threats: fail closed on npm auto-inclusions, scripts, dependencies and oversized packs.
import {readFile, lstat, mkdir, mkdtemp, writeFile, rm, readdir} from 'node:fs/promises';
import {execFileSync} from 'node:child_process';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {onlyTarball} from './checksums.mjs';
import {PACKAGE_FILES, MAX_PACKED_BYTES, MAX_UNPACKED_BYTES, checkManifest} from './policy.mjs';
export function checkPackReport(report) {
  if (!Array.isArray(report) || report.length !== 1) throw new Error('Expected one package');
  const pack = report[0];
  if (!Number.isSafeInteger(pack.size) || pack.size <= 0 || pack.size > MAX_PACKED_BYTES ||
      !Number.isSafeInteger(pack.unpackedSize) || pack.unpackedSize <= 0 || pack.unpackedSize > MAX_UNPACKED_BYTES)
    throw new Error('Package size cap exceeded or invalid');
  const names = pack.files.map(f => f.path);
  if (names.length !== PACKAGE_FILES.length || new Set(names).size !== names.length || names.some(n => !PACKAGE_FILES.includes(n)))
    throw new Error('Pack files differ from allowlist');
  return pack;
}
export async function checkPack(directory, {pack = false} = {}) {
  const cwd = path.resolve(directory);
  if (pack && (await readdir(cwd)).some(f => f.endsWith('.tgz'))) throw new Error('Pack requires no existing tarballs');
  const pkg = JSON.parse(await readFile(path.join(cwd, 'package.json')));
  checkManifest(pkg);
  for (const file of PACKAGE_FILES) if (!(await lstat(path.join(cwd, file))).isFile()) throw new Error(`Not a regular file: ${file}`);
  const scratch = path.resolve(process.env.BURST_RELEASE_TMP || path.join(cwd, '.release-tmp'));
  await mkdir(scratch, {recursive: true});
  const env = {...process.env, npm_config_offline: 'true', npm_config_cache: path.join(scratch, 'npm-cache'),
    npm_config_userconfig: path.join(scratch, 'empty.npmrc'), npm_config_globalconfig: path.join(scratch, 'global.npmrc'),
    npm_config_ignore_scripts: 'true', npm_config_audit: 'false', npm_config_fund: 'false', npm_config_update_notifier: 'false', TMPDIR: scratch};
  await writeFile(env.npm_config_userconfig, '');
  await writeFile(env.npm_config_globalconfig, '');
  const npm = args => execFileSync('npm', args, {cwd, env, encoding: 'utf8', timeout: 60000, maxBuffer: 2 * 1024 * 1024});
  const dry = checkPackReport(JSON.parse(npm(['pack', '--dry-run', '--json', '--offline', '--ignore-scripts'])));
  if (!pack) return dry;
  const actual = checkPackReport(JSON.parse(npm(['pack', '--json', '--offline', '--ignore-scripts'])));
  if (!/^[A-Za-z0-9][A-Za-z0-9.+_-]*\.tgz$/.test(actual.filename)) throw new Error('Invalid tarball name');
  await onlyTarball(cwd, actual.filename);
  const project = await mkdtemp(path.join(scratch, 'install-'));
  try {
    await writeFile(path.join(project, 'package.json'), '{"private":true,"type":"module"}\n');
    execFileSync('npm', ['install', path.join(cwd, actual.filename), '--offline', '--ignore-scripts', '--no-audit', '--no-fund'], {cwd: project, env, timeout: 60000, stdio: 'pipe'});
    const imports = Object.keys(pkg.exports).map(sub => `await import(${JSON.stringify(pkg.name + (sub === '.' ? '' : sub.slice(1)))});`).join('\n');
    await writeFile(path.join(project, 'imports.mjs'), imports);
    execFileSync(process.execPath, ['imports.mjs'], {cwd: project, env, timeout: 30000, stdio: 'pipe'});
  } finally {await rm(project, {recursive: true, force: true});}
  return actual;
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  console.log(JSON.stringify(await checkPack(process.argv[2] || '.', {pack: process.argv.includes('--pack')}), null, 2));
}

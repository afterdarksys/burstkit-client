// Threats: unsigned sums alone do not authenticate a release; pin the signing key separately.
import {createHash, timingSafeEqual} from 'node:crypto';
import {readFile, writeFile, lstat, readdir} from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const validName = name => /^[A-Za-z0-9][A-Za-z0-9.+_-]*\.tgz$/.test(name);
export async function onlyTarball(directory, name) {
  const files = (await readdir(directory)).filter(f => f.endsWith('.tgz'));
  if (files.length !== 1 || files[0] !== name) throw new Error('Expected exactly one tarball matching the checked filename');
}
async function digest(directory, name, algorithm = 'sha256') {
  if (!validName(name) || !(await lstat(path.join(directory, name))).isFile()) throw new Error('Expected regular tarball basename');
  return createHash(algorithm).update(await readFile(path.join(directory, name))).digest();
}
export async function writeSums(directory, names) {
  if (names.length !== 1) throw new Error('Expected exactly one tarball');
  await digest(directory, names[0]);
  await onlyTarball(directory, names[0]);
  const lines = [];
  for (const name of [...names].sort()) lines.push(`${(await digest(directory, name)).toString('hex')}  ${name}\n`);
  await writeFile(path.join(directory, 'SHA256SUMS'), lines.join(''), {flag: 'wx'});
}
export async function checkSums(directory) {
  if (!(await lstat(path.join(directory, 'SHA256SUMS'))).isFile()) throw new Error('Expected regular SHA256SUMS');
  const text = await readFile(path.join(directory, 'SHA256SUMS'), 'utf8');
  if (!text.endsWith('\n') || !text.trim()) throw new Error('Invalid SHA256SUMS');
  const seen = new Set();
  for (const line of text.slice(0, -1).split('\n')) {
    const match = /^([a-f0-9]{64})  ([A-Za-z0-9][A-Za-z0-9.+_-]*\.tgz)$/.exec(line);
    if (!match || seen.has(match[2])) throw new Error('Invalid SHA256SUMS record');
    seen.add(match[2]);
    await onlyTarball(directory, match[2]);
    if (!timingSafeEqual(Buffer.from(match[1], 'hex'), await digest(directory, match[2]))) throw new Error(`Checksum mismatch: ${match[2]}`);
  }
}
export async function integrity(file) {
  return 'sha512-' + (await digest(path.dirname(file), path.basename(file), 'sha512')).toString('base64');
}
export const signingCommands = `# Run locally in the artifact directory, with your offline release key mounted.
# Set RELEASE_SIGNING_KEY, RELEASE_PUBLIC_KEY and RELEASE_KEY_FINGERPRINT yourself.
burst-cli crypt sign --key "$RELEASE_SIGNING_KEY" --in SHA256SUMS --out SHA256SUMS.sig
burst-cli crypt verify --key "$RELEASE_PUBLIC_KEY" --in SHA256SUMS --sig SHA256SUMS.sig --expect-fingerprint "$RELEASE_KEY_FINGERPRINT"
node release/checksums.mjs check .`;
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [mode, directory, ...names] = process.argv.slice(2);
  if (mode === 'write') {await writeSums(directory, names); console.log(signingCommands);}
  else if (mode === 'check') await checkSums(directory);
  else if (mode === 'integrity' && directory && !names.length) console.log(await integrity(directory));
  else throw new Error('Usage: checksums.mjs write DIR TARBALL | check DIR | integrity TARBALL');
}

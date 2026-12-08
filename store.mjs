// Threats: accidental credential disclosure, symlinks and torn writes. Requires
// an existing private directory owned by this user; cannot protect a compromised
// account. Never shares the CLI or desktop credential location. clear() removes
// the token file even under a since-loosened directory mode, so logout cannot
// leave it behind; expired stored credentials load as absent.
import {open,lstat,rename,unlink} from 'node:fs/promises';
import {constants} from 'node:fs';
import {dirname,resolve,basename} from 'node:path';
import {randomUUID} from 'node:crypto';
import {failure} from './errors.mjs';
const stores=new WeakMap();
export function validateCredential(c) {
  if(!c || c.cookie_name!=='__Host-burst_session' || typeof c.session_token!=='string'||!/^[0-9a-f]{64}$/.test(c.session_token)||typeof c.csrf_token!=='string'||!/^[0-9a-f]{64}$/.test(c.csrf_token)||!Number.isSafeInteger(c.expires_at)||c.expires_at<=Date.now()/1000)throw failure('invalid_store');
  return {cookie_name:c.cookie_name,session_token:c.session_token,csrf_token:c.csrf_token,expires_at:c.expires_at};
}
export function createFileStore(path) {
  if(typeof path!=='string'||!path||path.includes('\0'))throw failure('invalid_store');
  path=resolve(path);
  const directory=dirname(path);
  async function check(modeChecked=true) {
    const d=await lstat(directory);
    if(!d.isDirectory()||d.isSymbolicLink()||d.uid!==process.getuid()||modeChecked&&(d.mode&0o077)!==0)throw failure('invalid_store');
  }
  async function load() {
    let file;
    try {
      await check();
      try {file=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW);}catch(e){if(e.code==='ENOENT')return null;throw e;}
      const s=await file.stat();
      if(!s.isFile()||s.uid!==process.getuid()||(s.mode&0o777)!==0o600||s.size>4096)throw failure('invalid_store');
      const bytes=Buffer.alloc(4097);const {bytesRead}=await file.read(bytes,0,bytes.length,0);
      if(bytesRead>4096)throw failure('invalid_store');
      const c=JSON.parse(bytes.subarray(0,bytesRead).toString('utf8'));
      // An expired session is absent, not corrupt; the caller clears it.
      if(Number.isSafeInteger(c?.expires_at)&&c.expires_at<=Date.now()/1000)return null;
      return validateCredential(c);
    } catch {throw failure('invalid_store');}
    finally {if(file)await file.close();}
  }
  async function save(value) {
    let file,temp;
    try {
      const c=validateCredential(value);await check();
      // Refuse an existing unsafe file before replacing it.
      await load();
      temp=resolve(directory,`.${basename(path)}-${randomUUID()}`);
      file=await open(temp,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
      await file.writeFile(JSON.stringify(c));await file.sync();await file.close();file=null;
      await rename(temp,path);temp=null;
    } catch {throw failure('invalid_store');}
    // Cleanup must not replace the original error.
    finally {if(file)await file.close().catch(()=>{});if(temp)await unlink(temp).catch(()=>{});}
  }
  // Logout must remove the token even if the directory mode was loosened later.
  // lstat/unlink never follow a symlink at the path: only the link is removed.
  async function clear() {
    try {
      await check(false);
      const s=await lstat(path);
      if(!s.isFile()&&!s.isSymbolicLink())throw failure('invalid_store');
      await unlink(path);
    } catch(e) {if(e.code!=='ENOENT')throw failure('invalid_store');}
  }
  const store=Object.freeze({toString:()=> '[Burst file store]',toJSON:()=> '[Burst file store]'});
  stores.set(store,{load,save,clear});return store;
}
export function storeMethods(store) {
  const methods=stores.get(store);if(!methods)throw failure('invalid_store');return methods;
}

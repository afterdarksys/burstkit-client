// Threats: stolen handoff verifier, credential disclosure, stale login
// completion, and live sessions orphaned by a superseded sign-in or a re-sign-in
// (revoked best-effort). Tolerates bounded client/server clock skew. Does NOT
// guarantee revocation when the server is unreachable. This is a full-account
// native handoff, not OAuth or device flow.
import {randomBytes, createHash} from 'node:crypto';
import {createTransport, endpointOrigin, delay} from './transport.mjs';
import {createClient} from './index.mjs';
import {failure, BurstError} from './errors.mjs';
import {createFileStore, storeMethods, validateCredential} from './store.mjs';
export {createFileStore};
if(typeof window!=='undefined'||typeof document!=='undefined')throw failure('invalid_request');
const redacted=()=> '[Burst native client]';
export function createNativeClient(options={}) {
  let credential=null, generation=0;
  const store=options.store?storeMethods(options.store):null;
  let storageQueue=Promise.resolve();
  // The caller receives each rejection; keep only the queue tail usable for logout cleanup.
  function stored(task){const run=storageQueue.then(task);storageQueue=run.catch(()=>{});return run;}
  const auth=c=>({cookie:`${c.cookie_name}=${c.session_token}`,csrf:c.csrf_token});
  const transport=createTransport({...options,session:false,credentials:()=>credential?auth(credential):{}});
  // Best-effort server revocation of a credential this client is dropping.
  // Errors are swallowed on purpose: the credential is discarded either way and
  // the error must not carry it. No caller signal: an abort must not skip it.
  async function revoke(c) {
    try {await createTransport({...options,session:false,credentials:()=>auth(c)}).request('logout',{body:{}});}catch{}
  }
  const guarded={
    begin(operation,input){
      if(operation.startsWith('nativeLogin')||operation==='logout')throw failure('invalid_request');
      const intent=transport.begin(operation,input),started=generation;
      return Object.freeze({async execute(options){
        if(started!==generation)throw failure('session_changed');
        const result=await intent.execute(options);
        if(started!==generation)throw failure('session_changed');
        return result;
      },toJSON:redacted,toString:redacted});
    },
    request(operation,input,options){return this.begin(operation,input).execute(options);},
  };
  return Object.freeze({...createClient(guarded),toJSON:redacted,toString:redacted,
    async restore() {
      const started=++generation;credential=null;
      if(!store)throw failure('invalid_store');
      // load() reports an expired credential as absent; remove its file too.
      const value=await stored(async()=>{const v=await store.load();if(!v)await store.clear();return v;});
      if(started!==generation)throw failure('session_changed');
      credential=value;return !!value;
    },
    async signIn({label='Node script',onApproval,signal}={}) {
      if(typeof onApproval!=='function')throw failure('invalid_request');
      // Signing in again logs the previous session out first (memory, else store).
      const started=++generation,previous=credential;credential=null;
      if(store)await stored(async()=>{
        const old=previous??await store.load().catch(()=>null);
        if(old)await revoke(old);
        await store.clear();
      });
      else if(previous)await revoke(previous);
      const verifier=randomBytes(48).toString('base64url');
      const challenge=createHash('sha256').update(verifier).digest('base64url');
      const start=await transport.request('nativeLoginStart',{body:{label,code_challenge:challenge}},{signal});
      if(started!==generation)throw failure('session_changed');
      // expires_at is server time (server sets now+300). Allow 120s of local
      // clock skew in the bound, and poll against a local deadline so a clock
      // behind or ahead of the server neither refuses nor cuts short sign-in.
      const remaining=Number.isSafeInteger(start?.expires_at)?start.expires_at-Date.now()/1000:NaN;
      if(!/^cli_[A-Za-z0-9_-]{1,60}$/.test(start?.request_id)||! /^[A-F0-9]{8}$/.test(start?.user_code)||start?.interval_seconds!==2||!(start.expires_at>0)||!(remaining<=300+120))throw failure('invalid_response');
      const deadline=Date.now()+Math.max(30,Math.min(300,remaining))*1000;
      const expected=`${endpointOrigin(options.endpoint,options.allowLoopbackHTTP)}/auth/cli/approve?request=${start.request_id}`;
      if(start.verification_uri!==expected)throw failure('invalid_origin');
      try {await onApproval(Object.freeze({verificationUri:expected,userCode:start.user_code,expiresAt:start.expires_at}));}
      catch {throw failure('invalid_request');}
      while(Date.now()<deadline) {
        if(started!==generation)throw failure('session_changed');
        await delay(2000,signal);
        if(started!==generation)throw failure('session_changed');
        try {
          const token=await transport.request('nativeLoginToken',{body:{request_id:start.request_id,code_verifier:verifier}},{signal});
          if(token?.cookie_name!=='__Host-burst_session'||! /^[0-9a-f]{64}$/.test(token?.session_token)||! /^[0-9a-f]{64}$/.test(token?.csrf_token)||!Number.isSafeInteger(token?.expires_at)||token.expires_at<=Date.now()/1000)throw failure('invalid_response');
          const checked=validateCredential(token);
          // The server has minted a session: any exit that does not adopt it revokes it.
          try {
            if(started!==generation)throw failure('session_changed');
            if(store)await stored(async()=>{if(started!==generation)throw failure('session_changed');await store.save(checked);});
            if(started!==generation)throw failure('session_changed');
          } catch(e) {await revoke(checked);throw e;}
          credential=checked;
          return Object.freeze({expiresAt:token.expires_at});
        } catch(e) {if(e instanceof BurstError && e.status===428 && e.code==='authorization_pending')continue;throw e;}
      }
      throw failure('native_request_expired');
    },
    async logout({signal}={}) {
      const started=++generation;
      const pending=credential?transport.request('logout',{body:{}},{signal}):Promise.resolve();
      credential=null;
      try {return await pending;}
      finally {if(started===generation)credential=null;if(store)await stored(()=>started===generation?store.clear():undefined);}
    },
  });
}

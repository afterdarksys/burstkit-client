// Threats: J1 browser secret exposure, J21 cross-surface credentials, callback
// injection, redirects and stale exchanges. Cannot protect a compromised game
// server or revoke credentials while control is unreachable.
import {createHash, timingSafeEqual} from 'node:crypto';
import {inspect} from 'node:util';
import {createTransport, endpointOrigin} from './transport.mjs';
import {failure} from './errors.mjs';
import {contract} from './contract.mjs';
export {BurstError, SPEC_SHA256} from './transport.mjs';
if('window' in globalThis || 'document' in globalThis)throw failure('invalid_request');
const redact=()=> '[Burst app credentials]';
const hex=/^[0-9a-f]{64}$/;
const statePattern=/^[A-Za-z0-9._~-]{16,256}$/;
const random=()=>Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
const hash=value=>createHash('sha256').update(value).digest();
function credential(value) {
  if(!value||!hex.test(value.app_token)||!Number.isSafeInteger(value.expires_at)||value.expires_at<=Date.now()/1000)throw failure('invalid_store');
  const out={toJSON:redact,toString:redact,[inspect.custom]:redact};
  for(const key of ['app_token','expires_at'])Object.defineProperty(out,key,{value:value[key]});
  return Object.freeze(out);
}
/** One store and client per player connection; custom stores are trusted code. */
export function createAppMemoryStore() {
  let value=null;
  return Object.freeze({async load(){return value;},async save(v){value=credential(v);},async clear(){value=null;},toJSON:redact,toString:redact,[inspect.custom]:redact});
}
/** Builds the browser URL only; never normalizes the registered redirect URI. */
export function connectURL({clientId,redirectUri,state=random(),endpoint,allowLoopbackHTTP=false}={}) {
  if(typeof clientId!=='string'||!/^apc_[0-9a-f]{24}$/.test(clientId)||typeof redirectUri!=='string'||!redirectUri||redirectUri.length>512||typeof state!=='string'||!statePattern.test(state))throw failure('invalid_request');
  const verifier=random(),url=new URL('/auth/apps/connect',endpointOrigin(endpoint,allowLoopbackHTTP));
  url.search=new URLSearchParams({client_id:clientId,redirect_uri:redirectUri,state,code_challenge:hash(verifier).toString('base64url'),code_challenge_method:'S256'}).toString();
  return Object.freeze({url:url.href,state,verifier,toJSON:redact,toString:redact,[inspect.custom]:redact});
}
export function createAppClient({clientId,clientSecret,redirectUri,store=createAppMemoryStore(),...options}={}) {
  if(typeof clientSecret!=='string'||!hex.test(clientSecret))throw failure('invalid_request');
  connectURL({clientId,redirectUri,...options});
  if(!store||!['load','save','clear'].every(k=>typeof store[k]==='function'))throw failure('invalid_store');
  let current=null,generation=0,queue=Promise.resolve();
  const basic='Basic '+Buffer.from(clientId+':'+clientSecret).toString('base64');
  const transport=createTransport({...options,session:false,app:true,credentials:()=>({basic,appToken:current?.app_token})});
  function stored(task){const run=queue.then(task).catch(()=>{throw failure('invalid_store');});queue=run.catch(()=>{});return run;}
  async function revoke(c){try{await createTransport({...options,app:true,session:false,credentials:()=>({basic,appToken:c.app_token})}).request('appConnectLogout',{body:{}});}catch{ /* Best effort; discarded locally regardless. */ }}
  function begin(operation,input){
    if(!Object.hasOwn(contract.appRoutes,operation)||['appConnectToken','appConnectLogout'].includes(operation))throw failure('invalid_request');
    const started=generation,intent=transport.begin(operation,input);
    return Object.freeze({async execute(opts){if(started!==generation)throw failure('session_changed');if(!current||current.expires_at<=Date.now()/1000)throw failure('app_credential_invalid');const result=await intent.execute(opts);if(started!==generation)throw failure('session_changed');return result;},toJSON:redact,toString:redact,[inspect.custom]:redact});
  }
  const client={begin,connectURL:({state}={})=>connectURL({clientId,redirectUri,...options,state}),toJSON:redact,toString:redact,[inspect.custom]:redact,
    async restore(){const started=++generation;current=null;const value=await stored(()=>store.load());if(started!==generation)throw failure('session_changed');if(!value)return false;try{current=credential(value);}catch{throw failure('invalid_store');}return true;},
    async exchange({code,state,expectedState,verifier},requestOptions){
      if(typeof state!=='string'||typeof expectedState!=='string'||!statePattern.test(state)||!statePattern.test(expectedState)||!timingSafeEqual(hash(state),hash(expectedState)))throw failure('state_mismatch');
      if(typeof code!=='string'||!hex.test(code)||typeof verifier!=='string'||!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier))throw failure('invalid_request');
      const started=++generation,old=current;current=null;
      if(old)await revoke(old);await stored(()=>store.clear());
      if(started!==generation)throw failure('session_changed');
      const result=await transport.request('appConnectToken',{body:{code,code_verifier:verifier,redirect_uri:redirectUri}},requestOptions);
      let c;try{c=credential(result);}catch{throw failure('invalid_response');}
      try{
        if(started!==generation)throw failure('session_changed');
        await stored(()=>started===generation?store.save(c):undefined);
        if(started!==generation)throw failure('session_changed');
        current=c;return Object.freeze({expiresAt:c.expires_at});
      }catch(e){await revoke(c);throw e;}
    },
    async logout(opts){const started=++generation;const pending=current?transport.request('appConnectLogout',{body:{}},opts):Promise.resolve();current=null;try{return await pending;}finally{await stored(()=>started===generation?store.clear():undefined);}}
  };
  for(const name of Object.keys(contract.appRoutes))if(!['appConnectToken','appConnectLogout'].includes(name))client[name]=(input,opts)=>begin(name,input).execute(opts);
  return Object.freeze(client);
}

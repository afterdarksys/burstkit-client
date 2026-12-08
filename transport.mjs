// Threats: credential redirects, origin/path injection, unbounded bodies and
// waits, duplicate writes, secret-bearing errors, and retry storms (429/503
// back off at least 1s then 2s even without a usable Retry-After). Does not grant authority
// or choose browser TLS algorithms; TLS verification belongs to the runtime.
import {contract, SPEC_SHA256} from './contract.mjs';
import {BurstError, failure, apiError} from './errors.mjs';
import {assertSchema} from './schema.mjs';
export {SPEC_SHA256, BurstError};
export const ORIGIN = 'https://goburst.app';
export const MAX_BODY_BYTES = 2 * 1024 * 1024;
const encoder = new TextEncoder();
const id = /^[A-Za-z0-9_-]{1,64}$/;
const version = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?$/;
const browser = () => typeof window !== 'undefined' || typeof document !== 'undefined';
const redact = () => '[Burst client]';
const json = /^application\/json(?:\s*;|$)/i;

export function endpointOrigin(endpoint=ORIGIN, allowLoopbackHTTP=false) {
  if(endpoint===ORIGIN)return endpoint;
  if(allowLoopbackHTTP===true && typeof endpoint==='string' && /^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?$/.test(endpoint)) {
    try {const u=new URL(endpoint);if(u.port==='0')throw Error();return u.origin;}catch{}
  }
  throw failure('invalid_origin');
}
export async function readJSON(response, signal) {
  if(!json.test(response.headers.get('Content-Type')||'')) {
    await response.body?.cancel(); throw failure('invalid_response');
  }
  const bytes=await readBytes(response,signal,MAX_BODY_BYTES);
  try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));}
  catch {throw failure('invalid_response');}
}
export async function readBytes(response,signal,cap) {
  if(!response.body)throw failure('invalid_response');
  const reader=response.body.getReader();let size=0;const chunks=[];
  const abort=()=>{void reader.cancel().catch(()=>{});};
  signal.addEventListener('abort',abort,{once:true});
  try {
    for(;;){if(signal.aborted)throw failure('aborted');const {done,value}=await reader.read();if(signal.aborted)throw failure('aborted');if(done)break;
      size+=value.byteLength;if(size>cap){await reader.cancel();throw failure('response_too_large');}chunks.push(value);}
    const declared=response.headers.get('Content-Length');
    if(!response.headers.get('Content-Encoding') && declared!==null && (!/^\d+$/.test(declared)||Number(declared)!==size))throw failure('invalid_response');
    const bytes=new Uint8Array(size);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.byteLength;}return bytes;
  }finally{signal.removeEventListener('abort',abort);reader.releaseLock();}
}

/** Create a pinned JSON/binary transport. fetch is an explicit trusted test adapter. */
export function createTransport({endpoint=ORIGIN, fetch:fetcher=globalThis.fetch, timeoutMs=10000, credentials=()=>({}), session=false, allowLoopbackHTTP=false, app=false}={}) {
  endpoint=endpointOrigin(endpoint,allowLoopbackHTTP);
  const routes=app?contract.appRoutes:contract.routes;
  if(!Number.isInteger(timeoutMs)||timeoutMs<1||timeoutMs>120000||typeof fetcher!=='function')throw failure('invalid_request');
  if(session && (endpoint!==ORIGIN || !browser() || globalThis.location?.origin!==ORIGIN))throw failure('invalid_origin');
  function begin(operation, input={}) {
    try {
      if(!Object.hasOwn(routes,operation))throw failure('invalid_request');
      const route=routes[operation];
      const {params={},query={},body,headers:provided={}}=input;
      const extra={};
      const allowed=route.parameters.filter(p=>p.in==='header' && ['If-Match','Range','X-Burst-Chunk-SHA256'].includes(p.name));
      if(!provided || Object.keys(provided).some(k=>!allowed.some(p=>p.name===k)))throw failure('invalid_request');
      for(const p of allowed){const v=provided[p.name];if(v===undefined){if(p.required)throw failure('invalid_request');continue;}assertSchema(v,p.schema);extra[p.name]=v;}
      if(route.binaryResponse && !/^bytes=\d+-\d+$/.test(extra.Range||''))throw failure('invalid_request');
      if(route.binaryResponse){const [a,b]=extra.Range.slice(6).split('-').map(Number);if(!Number.isSafeInteger(a)||!Number.isSafeInteger(b)||a>b||b-a+1>MAX_BODY_BYTES)throw failure('invalid_request');}
      if(!params||!query||typeof params!=='object'||typeof query!=='object')throw failure('invalid_request');
      const expected=route.parameters.filter(p=>p.in==='path');
      if(Object.keys(params).some(k=>!expected.some(p=>p.name===k)))throw failure('invalid_request');
      let path=route.path;
      for(const p of expected){if(typeof params[p.name]!=='string'||params[p.name].length>64||!(p.name==='version'?version:id).test(params[p.name]))throw failure('invalid_request');assertSchema(params[p.name],p.schema);path=path.replace(`{${p.name}}`,params[p.name]);}
      const search=new URLSearchParams();
      const qparams=route.parameters.filter(p=>p.in==='query');
      if(Object.keys(query).some(k=>!qparams.some(p=>p.name===k)))throw failure('invalid_request');
      for(const p of qparams){const v=query[p.name];if(v===undefined){if(p.required)throw failure('invalid_request');continue;}assertSchema(v,p.schema);search.set(p.name,String(v));}
      let encoded;
      if(route.binaryRequest){if(!(body instanceof Uint8Array)||!body.length||body.length>route.cap)throw failure('invalid_request');encoded=Uint8Array.prototype.slice.call(body);}
      else if(body!==undefined){if(!route.body)throw failure('invalid_request');encoded=JSON.stringify(body);if(typeof encoded!=='string'||encoder.encode(encoded).length>route.cap)throw failure('invalid_request');assertSchema(JSON.parse(encoded),route.body);}
      else if(route.bodyRequired)throw failure('invalid_request');
      const key=['GET','PUT'].includes(route.method)?undefined:globalThis.crypto.randomUUID();
      // Secret-bearing request data lives only in this closure, never on the intent.
      const intent=Object.freeze({execute:(options)=>execute(route,path+(search.size?'?'+search:''),encoded,key,operation==='appConnectToken'?{...options,retry:false}:options,extra),toJSON:redact,toString:redact});
      return intent;
    } catch {throw failure('invalid_request');}
  }
  async function execute(route,path,body,key,{retry=false,signal}={},extra={}) {
    let auth;
    try {auth={...credentials()};}catch{throw failure('invalid_request');}
    for(let attempt=0;;attempt++) {
      try {return await once(route,path,body,key,signal,auth,extra);}
      catch(e) {
        if(!retry || attempt>=2 || !(e instanceof BurstError) || ![429,503].includes(e.status))throw e;
        // A missing, zero or unparseable Retry-After still waits 1s then 2s.
        await delay(Math.max(e.retryAfter,attempt+1)*1000,signal);
      }
    }
  }
  async function once(route,path,body,key,signal,auth,extra) {
    if(signal?.aborted)throw failure('aborted');
    const controller=new AbortController();let timedOut=false;
    const abort=()=>controller.abort();signal?.addEventListener('abort',abort,{once:true});
    const timer=setTimeout(()=>{timedOut=true;controller.abort();},timeoutMs);
    try {
      const headers={Accept:route.binaryResponse?'application/octet-stream':'application/json',...extra};
      if(app){if(!auth.basic || route.security.some(s=>'appToken' in s)&&!auth.appToken)throw failure('app_credential_invalid');headers.Authorization=auth.basic;if(auth.appToken)headers['Burst-App-Token']=auth.appToken;}
      if(body!==undefined)headers['Content-Type']=route.binaryRequest?'application/octet-stream':'application/json';
      if(!session && auth.cookie)headers.Cookie=auth.cookie;
      if(!['GET','HEAD'].includes(route.method)){if(key)headers['Idempotency-Key']=key;if(!session)headers.Origin=endpoint;
        if(route.security.some(s=>'csrfToken' in s) && !auth.csrf)throw failure('invalid_request');
        if(auth.csrf)headers['X-CSRF-Token']=auth.csrf;
      }
      const response=await fetcher(endpoint+path,{method:route.method,headers,body,redirect:browser()?'error':'manual',credentials:session?'same-origin':'omit',signal:controller.signal,cache:'no-store',referrerPolicy:'no-referrer'});
      if(response.redirected || response.type==='opaqueredirect' || response.status>=300&&response.status<400){await response.body?.cancel();throw failure('redirect_refused');}
      if(response.url && new URL(response.url).origin!==endpoint){await response.body?.cancel();throw failure('invalid_origin');}
      if(!response.ok) {
        // Edge/proxy failures (HTML 502/503/429) still carry status and Retry-After.
        let data;
        if(json.test(response.headers.get('Content-Type')||''))data=await readJSON(response,controller.signal).catch(()=>undefined);
        else await response.body?.cancel();
        const error=apiError(response,data);if(app)error.requestId='';throw error;
      }
      if(route.binaryResponse){
        const [start,end]=extra.Range.slice(6).split('-').map(Number),m=/^bytes (\d+)-(\d+)\/(\d+)$/.exec(response.headers.get('Content-Range')||'');
        if(response.status!==206||!m||Number(m[1])!==start||Number(m[2])!==end||!Number.isSafeInteger(Number(m[3]))||Number(m[3])<=end){await response.body?.cancel();throw failure('invalid_response');}
        const bytes=await readBytes(response,controller.signal,end-start+1);if(bytes.length!==end-start+1)throw failure('invalid_response');return bytes;
      }
      return await readJSON(response,controller.signal);
    } catch(e) {
      if(timedOut)throw failure('timeout');
      if(signal?.aborted)throw failure('aborted');
      if(e instanceof BurstError)throw e;
      throw failure('network_error');
    } finally {clearTimeout(timer);signal?.removeEventListener('abort',abort);}
  }
  return Object.freeze({begin,request:(operation,input,options)=>begin(operation,input).execute(options),toJSON:redact,toString:redact});
}
export function delay(ms,signal) {
  return new Promise((resolve,reject)=>{
    if(signal?.aborted){reject(failure('aborted'));return;}
    const abort=()=>{clearTimeout(timer);signal?.removeEventListener('abort',abort);reject(failure('aborted'));};
    const timer=setTimeout(()=>{signal?.removeEventListener('abort',abort);resolve();},ms);
    signal?.addEventListener('abort',abort,{once:true});
  });
}

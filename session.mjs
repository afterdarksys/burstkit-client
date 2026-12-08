// Threats: first-party cookie use on another origin, missing CSRF and stale
// responses after logout. HttpOnly cookies stay entirely with the browser.
import {createTransport, ORIGIN} from './transport.mjs';
import {createClient} from './index.mjs';
import {failure} from './errors.mjs';
export async function createSessionClient(options={}) {
  if(globalThis.location?.origin!==ORIGIN)throw failure('invalid_origin');
  let csrf='', generation=0;
  const transport=createTransport({...options,session:true,credentials:()=>({csrf})});
  const me=await transport.request('getMe');
  if(typeof me?.csrf_token!=='string'||!/^[0-9a-f]{64}$/.test(me.csrf_token))throw failure('invalid_response');
  csrf=me.csrf_token;
  const guarded={
    begin(operation,input){
      if(operation.startsWith('nativeLogin')||operation==='logout')throw failure('invalid_request');
      const intent=transport.begin(operation,input), started=generation;
      return Object.freeze({async execute(options){
        if(!csrf||started!==generation)throw failure('session_changed');
        const result=await intent.execute(options);
        if(started!==generation)throw failure('session_changed');
        return result;
      }});
    },
    request(operation,input,options){return this.begin(operation,input).execute(options);},
  };
  return Object.freeze({...createClient(guarded),async logout(){
    const intent=transport.begin('logout',{body:{}});generation++;
    const pending=intent.execute();csrf='';
    return await pending;
  }});
}

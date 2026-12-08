// Threats: bounded allocation per chunk, malicious resume metadata and range
// responses. Control remains responsible for permission and immutable storage.
import {failure} from './errors.mjs';
export const MAX_CHUNK_BYTES=1048576;
const digest=async bytes=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),v=>v.toString(16).padStart(2,'0')).join('');
/** Source is random-access: read(start,endExclusive) returns at most one chunk. */
export function objectHelpers(transport) {
  return {
    async uploadChunked({params,size,read,uploadId,contentType='application/octet-stream',name},options) {
      if(!Number.isSafeInteger(size)||size<1||size>4294967296||typeof read!=='function')throw failure('invalid_request');
      const u=await transport.request(uploadId?'getUpload':'createUpload',uploadId?{params:{...params,upload:uploadId}}:{params,body:{size,content_type:contentType,...(name===undefined?{}:{name})}},options);
      if(!u||!Number.isInteger(u.chunk_size)||u.chunk_size<4096||u.chunk_size>MAX_CHUNK_BYTES||u.size!==size||u.chunk_count!==Math.ceil(size/u.chunk_size)||u.chunk_count>8192||u.state!=='open'||!Array.isArray(u.received)||u.received.some(i=>!Number.isInteger(i)||i<0||i>=u.chunk_count)||typeof u.upload_id!=='string'||!/^[A-Za-z0-9_-]{1,64}$/.test(u.upload_id)||uploadId&&u.upload_id!==uploadId)throw failure('invalid_response');
      const target={...params,upload:u.upload_id},received=new Set(u.received),chunks=[];
      for(let i=0;i<u.chunk_count;i++){
        if(options?.signal?.aborted)throw failure('aborted');
        const start=i*u.chunk_size,end=Math.min(size,start+u.chunk_size);let bytes;
        try{bytes=await read(start,end);}catch{throw failure('invalid_request');}
        if(!(bytes instanceof Uint8Array)||bytes.length!==end-start)throw failure('invalid_request');
        bytes=Uint8Array.prototype.slice.call(bytes);const sha=await digest(bytes);chunks.push(sha);
        if(!received.has(i))await transport.request('putUploadChunk',{params:{...target,index:String(i)},headers:{'X-Burst-Chunk-SHA256':sha},body:bytes},options);
      }
      return transport.request('commitUpload',{params:target,body:{chunks}},options);
    },
    readRange({params,start,end},options){
      if(!Number.isSafeInteger(start)||!Number.isSafeInteger(end)||start<0||end<start)throw failure('invalid_request');
      return transport.request('readObjectContent',{params,headers:{Range:`bytes=${start}-${end}`}},options);
    }
  };
}

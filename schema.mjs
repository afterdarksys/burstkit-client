// Threats: rejects malformed JSON inputs before dispatch; the server remains
// authoritative for permissions and semantic constraints not expressed in OpenAPI.
import {contract} from './contract.mjs';
import {failure} from './errors.mjs';
export function valid(value, schema, depth = 0) {
  if(depth > 64) return false;
  if(schema === false) return false;
  if(!schema || schema === true) return true;
  if(schema.$ref) return valid(value,contract.schemas[schema.$ref.split('/').at(-1)],depth+1);
  if(schema.oneOf && schema.oneOf.filter(s=>valid(value,s,depth+1)).length!==1)return false;
  if(schema.anyOf && !schema.anyOf.some(s=>valid(value,s,depth+1)))return false;
  if(schema.allOf && !schema.allOf.every(s=>valid(value,s,depth+1)))return false;
  if('const' in schema && value!==schema.const)return false;
  if(schema.enum && !schema.enum.includes(value))return false;
  if(Array.isArray(schema.type))return schema.type.some(type=>valid(value,{...schema,type},depth+1));
  const t = schema.type;
  if(t==='null')return value===null;
  if(t==='string')return typeof value==='string' && [...value].length >= (schema.minLength??0) && [...value].length <= (schema.maxLength??Infinity) && (!schema.pattern || new RegExp(schema.pattern).test(value));
  if(t==='boolean')return typeof value==='boolean';
  if(t==='integer'||t==='number')return typeof value==='number' && Number.isFinite(value) && (t!=='integer'||Number.isSafeInteger(value)) && value >= (schema.minimum??-Infinity) && value <= (schema.maximum??Infinity);
  if(t==='array')return Array.isArray(value) && value.length >= (schema.minItems??0) && value.length <= (schema.maxItems??Infinity) && value.every(v=>valid(v,schema.items,depth+1));
  if(t==='object'||schema.properties) {
    if(!value || typeof value!=='object'||Array.isArray(value))return false;
    if((schema.required||[]).some(k=>!Object.hasOwn(value,k)))return false;
    return Object.entries(value).every(([k,v])=>Object.hasOwn(schema.properties||{},k)?valid(v,schema.properties[k],depth+1):schema.additionalProperties!==false && valid(v,schema.additionalProperties,depth+1));
  }
  return true;
}
export function assertSchema(value,schema) { if(!valid(value,schema))throw failure('invalid_request'); }

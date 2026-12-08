import {objectHelpers} from './objects.mjs';
import {contract} from './contract.mjs';
export {createTransport, SPEC_SHA256, BurstError, ORIGIN, MAX_BODY_BYTES} from './transport.mjs';
/** Named area methods use OpenAPI operation IDs; begin() preserves write intent. */
export function createClient(transport) {
  const client={begin:transport.begin};
  for(const [operation,{area}] of Object.entries(contract.routes)) {
    if(area==='auth')continue;
    client[area]??={};
    client[area][operation]=(input,options)=>transport.request(operation,input,options);
  }
  Object.assign(client.objects,objectHelpers(transport));
  for(const value of Object.values(client))if(typeof value==='object')Object.freeze(value);
  return Object.freeze(client);
}

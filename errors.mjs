// Threats: never retain remote text, URLs, bodies, headers or exception causes.
// A correlation ID is untrusted; it is bounded and never part of the message.
import {contract} from './contract.mjs';
const codes = new Set(contract.codes);
const local = new Set(['invalid_request','invalid_origin','response_too_large','invalid_response','redirect_refused','timeout','aborted','network_error','request_failed','session_changed','invalid_store','state_mismatch']);
export class BurstError extends Error {
  constructor(code = 'request_failed', status = 0, requestId = '', retryAfter = 0) {
    code = codes.has(code) || local.has(code) ? code : 'request_failed';
    super(`Burst API: HTTP ${status} (${code})`);
    this.name = 'BurstError';
    this.status = status;
    this.code = code;
    this.requestId = typeof requestId === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(requestId) ? requestId : '';
    this.retryAfter = Number.isFinite(retryAfter) ? Math.max(0, Math.min(60, Math.floor(retryAfter))) : 0;
  }
}
export function failure(code) { return new BurstError(code); }
// Retry-After is delta-seconds or an IMF-fixdate HTTP-date; both cap at 60s.
function retryAfter(value) {
  if (/^\d+$/.test(value)) return Math.min(Number(value), 60);
  if (!/^[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT$/.test(value)) return 0;
  const at = Date.parse(value);
  return Number.isFinite(at) ? Math.max(0, Math.min(60, Math.ceil((at - Date.now()) / 1000))) : 0;
}
export function apiError(response, body) {
  const status = response.status;
  const fallback = status === 429 ? 'rate_limited' : status === 503 ? 'service_unavailable' : 'request_failed';
  return new BurstError(typeof body?.error === 'string' ? body.error : fallback, status, response.headers.get('X-Request-ID'),
    [429,503].includes(status) ? retryAfter(response.headers.get('Retry-After')?.trim() || '') : 0);
}

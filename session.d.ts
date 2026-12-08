import type {Client, TransportOptions} from './index.js';
export function createSessionClient(options?: Pick<TransportOptions, 'endpoint'|'fetch'|'timeoutMs'>): Promise<Client & {logout(): Promise<unknown>}>;

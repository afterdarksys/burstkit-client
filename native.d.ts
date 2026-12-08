import type {Client, TransportOptions} from './index.js';
export interface FileStore {toString(): string; toJSON(): string}
export function createFileStore(path: string): FileStore;
export function createNativeClient(options?: Pick<TransportOptions, 'endpoint'|'fetch'|'timeoutMs'|'allowLoopbackHTTP'> & {store?: FileStore}): Client & {
 restore(): Promise<boolean>;
 signIn(options: {label?: string; signal?: AbortSignal; onApproval: (approval: {verificationUri: string; userCode: string; expiresAt: number}) => void | Promise<void>}): Promise<{expiresAt: number}>;
 logout(options?: {signal?: AbortSignal}): Promise<unknown>;
};

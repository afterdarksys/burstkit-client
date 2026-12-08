import type {Operations} from './operations.js';
export type {Operations} from './operations.js';
export * from './schemas.js';
export const SPEC_SHA256: string;
export const ORIGIN: 'https://goburst.app';
export const MAX_BODY_BYTES: number;
export class BurstError extends Error { status: number; code: string; requestId: string; retryAfter: number; }
export interface RequestOptions {retry?: boolean; signal?: AbortSignal}
export interface Intent<T> {execute(options?: RequestOptions): Promise<T>}
export interface Transport {
 begin<K extends keyof Operations>(operation: K, input: Operations[K]['input']): Intent<Operations[K]['output']>;
 request<K extends keyof Operations>(operation: K, input?: Operations[K]['input'], options?: RequestOptions): Promise<Operations[K]['output']>;
}
export interface TransportOptions {endpoint?: string; allowLoopbackHTTP?: boolean; fetch?: typeof fetch; timeoutMs?: number; credentials?: () => {cookie?: string; csrf?: string}; session?: boolean}
export function createTransport(options?: TransportOptions): Transport;
export function createClient(transport: Transport): Client;
export interface Client {begin: Transport['begin'];
 me: Area<'getMe'>;
 spaces: Area<'listNetworks'|'getNetworkAccess'|'listSpaces'|'getSpace'|'getSpaceAccess'|'getSpaceUsage'|'listGrants'>;
 objects: Area<'uploadObject'|'listObjects'|'readObject'|'deleteObject'|'renewObject'|'createUpload'|'getUpload'|'commitUpload'|'abortUpload'|'putUploadChunk'|'readObjectContent'> & ObjectHelpers;
 games: Area<'getArcade'|'joinArcade'|'getGameCatalog'|'getGameLibrary'|'addToGameLibrary'|'createGameMatch'|'listGameMatches'|'acceptGameInvitation'|'getGameMatch'|'moveGameMatch'|'closeGameMatch'|'getCatalogVersionDetails'|'getCatalogVersionProof'|'getCatalogVersionStatus'>;
 boards: Area<'getGameBoard'|'getChainReactionBoard'|'listHostedAppBoards'|'getHostedAppBoard'>;
 consents: Area<'listAppConsents'|'getAppConsent'|'revokeAppConsent'>;
 accountKeys: Area<'listAccountKeys'|'getAccountKeyStatus'|'listAccountKeyAudit'>;
 wallets: Area<'listWallets'>;
 publicReads: Area<'listPublicCreators'|'getPublicCreator'|'listPublicListings'|'getPublicListing'|'getPublicDailyTop'|'listServiceKeys'>;
}
export type Area<K extends keyof Operations> = {[P in K]: (input?: Operations[P]['input'], options?: RequestOptions) => Promise<Operations[P]['output']>};

export interface ObjectHelpers {
 uploadChunked(input: {params: {network: string; space: string}; size: number; read(start: number,endExclusive: number): Promise<Uint8Array>|Uint8Array; uploadId?: string; contentType?: string; name?: string}, options?: RequestOptions): Promise<Operations['commitUpload']['output']>;
 readRange(input: {params: {network: string; space: string; object: string}; start: number; end: number}, options?: RequestOptions): Promise<Uint8Array>;
}

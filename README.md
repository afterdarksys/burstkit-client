# @burstkit/client

Plain ESM for Node 22+ and current browsers. No runtime dependencies.
Hosted-control acceptance has not been established.

The default endpoint is `https://goburst.app`. Local development may explicitly
set `allowLoopbackHTTP: true` with a bare `http://127.0.0.1`,
`http://[::1]` or `http://localhost` origin and optional port. All other HTTP,
alternate HTTPS origins, `control.goburst.app`, paths, credentials in URLs,
queries, fragments and redirects are refused. `/session` stays hosted-only.
The runtime
owns TLS negotiation and certificate verification; the SDK cannot choose a
browser's TLS algorithms.

## Native Node tool

Import `createNativeClient` from `./native.mjs` (the future `/native` export).

```js
const client = createNativeClient();
await client.signIn({
  label: 'My tool',
  onApproval({verificationUri, userCode}) {
    // Display these two approval fields to the user in your application's UI.
    showApproval(verificationUri, userCode);
  },
});
const networks = await client.spaces.listNetworks();
const intent = client.begin('uploadObject', {
  params: {network: 'example', space: 'example'},
  body: {data: 'aGVsbG8='},
});
const receipt = await intent.execute();
// After an ambiguous failure, retry THIS intent, not a new begin().
// await intent.execute({retry: true});
await client.logout();
```

This is the existing full-account native handoff, not an OAuth flow. It uses
S256, prompts through a caller-provided UI, and never opens a browser or logs
anything itself. Credentials remain in memory by default and are not returned
by sign-in. Logout discards local credentials even if the remote call fails;
a failed remote logout does not prove server revocation. Signing in again
first logs out the previous session (in memory, else in the store), and a
sign-in superseded by logout or another sign-in after the server issued its
session revokes that session; both revocations are best effort. The handoff
tolerates up to two minutes of local clock skew and polls for at most five
minutes of local time (at least 30 seconds when clocks disagree).

Optional persistence: create an application-specific directory with mode
`0700`, then pass `store: createFileStore('/absolute/private-dir/session.json')`
to `createNativeClient`. Existing files must be owned by the current user,
regular, non-symlink files with mode `0600`. Writes are atomic. Call
`await client.restore()` explicitly; malformed files are refused, and an
expired credential restores as signed out and its file is deleted. Logout
deletes the file (or a symlink at its path, never its target), even if the
directory mode has since been loosened. Never use the CLI's or desktop's session file. The
store cannot protect against other code running as the same user.

`/session` exports `await createSessionClient()` for Burst's own pages at
`https://goburst.app` only. It reads CSRF from `/v1/me`; HttpOnly cookies stay
in the browser. No localStorage/sessionStorage is used. It is not a browser
auth solution for third-party sites.

## Surface and request rules

Area methods use OpenAPI operation IDs. `selection.mjs` lists the deliberate
surface: me, network/space/access/grant reads, JSON objects and upload-session
metadata, arcade catalog/library/matches/moves/invitations, board reads,
consent list/withdrawal, account-key and wallet reads, public creator/listing
reads and service keys. Each method accepts `{params, query, headers, body}`, followed
by optional `{signal, retry}`. Path IDs are bounded ASCII identifiers (version parameters accept bounded semantic versions); query
parameters and request bodies are checked against the selected contract.
Responses retain their OpenAPI snake_case field names. The server remains
authoritative for permissions and semantic validation.

Requests use per-route caps (4 KiB native handoff, 64 KiB default, 2 MiB object
upload). Successful responses must be JSON and are read through a 2 MiB byte cap;
Content-Length is not trusted. Error responses keep their HTTP status,
request ID and Retry-After whatever their content type (an edge HTML 503
becomes `service_unavailable`, 429 `rate_limited`); a JSON error body, read
under the same cap, supplies the catalogue code. Timeout is 10 seconds per attempt, configurable
from 1 ms to 120 seconds, and covers headers and body. AbortSignal cancels both
requests and retry waits. No automatic retry occurs by default. `retry: true`
allows at most three attempts, only for 429/503, waiting the Retry-After
(delta-seconds or HTTP-date, clamped to 60 seconds) but at least 1 second
before the second attempt and 2 seconds before the third. An intent snapshots JSON bytes and a CSPRNG UUID key;
each execution snapshots credentials so retries cannot switch accounts.

`BurstError` contains only `status`, catalogue `code`, sanitized `requestId`
and `retryAfter` seconds. Unknown server codes become `request_failed`.
Transport failures have fixed codes such as `timeout`, `invalid_response`,
`response_too_large` and `redirect_refused`. Raw server text and exception
causes are never copied. Treat request IDs as untrusted correlation data.
The optional fetch adapter and core credential callback are trusted code,
intended for integration/tests; do not give them to untrusted plugins.

## External game server (`/app`)

`@burstkit/client/app` is Node-only and throws at import if `window` or
`document` exists. Keep the client secret on your game server, never in a
browser bundle, rendered page, log or repository. This is J20a API access,
not OAuth or an identity provider. It has no social, commerce, wallet,
full-account or other-app methods; scores have client trust only.

```js
import {createAppClient} from '@burstkit/client/app';

// Create one client/store for each player's connection, not a global singleton.
const client = createAppClient({clientId, clientSecret, redirectUri});
const pending = client.connectURL();
// Keep pending.state and pending.verifier in that player's server-side session.
// Redirect their browser to pending.url; never log the pending object.
// On the registered callback, use the stored expected state and verifier:
await client.exchange({
  code: callbackCode, state: callbackState,
  expectedState: pending.state, verifier: pending.verifier,
});
const player = await client.getConnectedPlayer();
const save = await client.getConnectedSave({params: {slot: '0'}});
await client.putConnectedSave({
  params: {slot: '0'}, headers: {'If-Match': `"${save.revision}"`},
  body: {value: {level: 2}},
});
await client.logout();
```

`connectURL({clientId, redirectUri, state?})` is also exported separately.
It generates S256 and 32-byte random state/verifier values. Pass the registered
redirect string unchanged; exchange uses the constructor's same string.
State is compared with Node's constant-time comparison over fixed-length
SHA-256 digests before any network call. Keep each callback's state/verifier
binding on your server and consume it once; do not retry a spent code.

Methods use OpenAPI operation IDs: `getConnectedPlayer`, `listConnectedSaves`,
`getConnectedSave`, `putConnectedSave`, `deleteConnectedSave`,
`cancelConnectedSaveDeletion`, `postConnectedScore`, `listConnectedBoards`,
`getConnectedBoard`, plus `logout`. Save mutations need the quoted revision
in `headers['If-Match']`; deletion and cancel take `body: {}`. Use `begin()`
to retain a mutation's idempotency key when retrying that same intent.
Each request sends Basic client auth and, after exchange, `Burst-App-Token`;
mutations send the endpoint Origin. Server refusal codes remain `BurstError`
codes. App errors discard request IDs because a remote server could echo a
credential there. Neither exchange nor restore returns a token.

The default store is memory. A custom trusted `store` implements async
`load()`, `save(credential)`, and `clear()`, scoped to this connection.
`credential.app_token` and `credential.expires_at` are readable by the store,
but non-enumerable; `String`, `JSON.stringify` and `util.inspect` redact them.
Persistence must deliberately serialize those two fields into your private
server store, never log them. `restore()` validates the stored credential;
expired or malformed credentials are refused. `logout()` clears local state
and the store even if the remote call fails. Superseded exchanges revoke
newly minted credentials best effort. Remote revocation is not guaranteed
when control is unreachable; the approving browser session and server expiry
remain authoritative (at most eight hours).

## Chunked objects and byte ranges

Native and session object areas now include `putUploadChunk`,
`readObjectContent`, `uploadChunked`, and `readRange`, alongside the JSON
create/get/commit/abort operations. No object operation is exposed by `/app`.

```js
const params = {network: 'example', space: 'example'};
// Save upload_id in your own resume record before transferring bytes.
const upload = await client.objects.createUpload({params, body: {size}});
await client.objects.uploadChunked({
  params, size, uploadId: upload.upload_id,
  read: (start, endExclusive) => source.read(start, endExclusive),
});
// After interruption, call uploadChunked with that same ID and source.
// To discard it: abortUpload({params: {...params, upload: upload.upload_id}, body: {}}).
const bytes = await client.objects.readRange({
  params: {...params, object: objectId}, start: 0, end: 1023,
});
```

`read` must return a Uint8Array of exactly the requested size. The helper gets
server status, validates 4 KiB–1 MiB chunk sizes and at most 8192 chunks,
rehashes every source chunk, skips already received indices, uploads missing
ones with `X-Burst-Chunk-SHA256`, and commits the ordered digest list. Keep the
source unchanged across resume; the server rejects a mismatched manifest.
Without `uploadId`, it creates a session first. For durable resume, explicitly
create and record the ID as above. Failures leave the upload available for
resume or explicit abort. There is no streaming browser-source adapter.

Ranges use inclusive start/end and are capped at 2 MiB per call. They require
206 and an exact matching `Content-Range`, a total beyond the end, and exactly
the requested number of bytes. A server-shortened range is refused; request
smaller windows if the server has a smaller range limit. Bodies are capped
while reading, regardless of Content-Length. Raw chunks are capped at 1 MiB;
commit JSON permits 1 MiB, matching the server's manifest limit.

Social/OAuth, media, commerce writes, operator routes, publication, first-party
run submission and JS signing remain outside this package's surface.


# Drop module: independent implementation

The Drop integration adds a normal DroidDeck store backed by a user-supplied Drop server. It was
written from a functional specification, not from Drop's source. This page records the sources,
the decisions the specification left open, the on-disk contract and the parts that still need a
live server.

## Process and provenance

- **Baseline:** DroidDeck `b072cedd16f99a2240e6c6667dbd56f57f1947db` (2026-12-04).
- **Specification:** `DroidDeck-Drop-Implementation-Plan-v3.md`, supplied by the requester. It
  describes observable protocol behaviour, data formats and acceptance criteria. It is not Drop
  source and contains no Drop implementation code.
- **Reference code read:** DroidDeck's own store code and its clean-room documents, especially
  `docs/development/amazon-cleanroom.md`, `app/src/main/rust/stores/JNI.md`, the shared Kotlin
  catalog/queue/install/account code, `StoreAccounts`, `SavedQueue`, `DownloadQueue`,
  `StoreInstalls`, `StoreInstallRoot`, `StoreLaunch`, and the existing Amazon/Epic store shapes.
- **Not read:** Drop Desktop, Drop server, `libraries/droplet`, any Drop crate, binary, asset,
  test or client source; no Drop code was copied, ported or mechanically rewritten.
- **Agent separation:** one implementer worked from the supplied spec. There was no separate
  implementation agent and reviewer, so this is a spec-driven independent reimplementation, not a
  courtroom-style isolated clean-room claim.

Public protocol references named by the specification:
<https://developer.droposs.org/> and <https://developer.droposs.org/web/depot>. No live endpoint was
contacted while writing this page.

## Layout

Rust, `app/src/main/rust/stores/src/drop/`:

| File | Role |
|---|---|
| `mod.rs` | module, `DropError` codes, hex helpers |
| `manifest.rs` | strict manifest parse, version file map, path safety, chunk/fragment plan, canonical fingerprint |
| `download.rs` | one chunk per call: streamed AES-128-CTR-64LE decrypt, SHA-256, fragment writes, sync, digest and whole-file verification |
| `ffi.rs` | JSON-based JNI plan handles |
| `tests.rs` | synthetic fixtures plus a loopback-free crypto reference vector |

Kotlin, `app/src/main/java/com/droiddeck/launcher/stores/drop/`:

| File | Role |
|---|---|
| `DropBackend.kt` | `StoreBackend` adapter; queue job; uninstall |
| `DropAuth.kt` | server URL, device code, ES384 JWT, encrypted account record, generation guard |
| `DropApi.kt` | typed client/depot API and redirect policy |
| `DropWebSocket.kt` | code-authorization socket |
| `DropLibrary.kt` | catalog mapping, cache, posters, search, version selection, launch-command parse |
| `DropNative.kt` | JNI bridge |
| `DropCheckpoint.kt` | atomic job/chunk journal |
| `DropInstaller.kt` | install lifecycle, retries, verification, sidecar |
| `DropRecovery.kt` | paused restart and journal/queue merge |
| `DropLoginActivity.kt` | the only Drop-specific dialog: server URL and device code |

Tests are in `app/src/test/java/com/droiddeck/launcher/stores/drop/`: `DropAuthTest`,
`DropApiTest`, `DropCheckpointTest` and `DropCommandTest`.

## Protocol choices

### Account and requests

- Server URL must be HTTPS, have a host, and carry no user info, query or fragment. A reverse-proxy
  path prefix is preserved. `http` exists only in tests.
- `POST /api/v1/client/auth/initiate` sends `name`, `platform=linux`, `capabilities={}` and
  `mode=code`. The response is accepted as a bare text code, a JSON string, or an object's `code`.
- `WSS /api/v1/client/auth/code/ws` carries the code in `Authorization`; the accepted message is
  `{"type":"token","value":"<clientId>/<token>"}`.
- `POST /api/v1/client/auth/handshake` sends `{clientId, token}` and receives `private`,
  `certificate` and `id`.
- Authenticated calls send `Authorization: JWT <clientId> <jwt>`. The JWT is ES384/P-384, `alg`
  `ES384`, `typ` `JWT`, `nbf` and `exp = nbf + 10`, base64url without padding. JCA produces DER;
  `DropAuth.derToJose` converts it to the JOSE 48-byte `R||S` form. A token is signed per request.
- `GET /api/v1/client/user` must succeed before the account is saved. The stable id and display name
  are kept; the private PEM, certificate and client id are sealed through `StoreAccounts`, which is
  strict for Drop (no plaintext fallback).
- A stored job is keyed by server hash, user id and game id, so two servers that reuse a remote game
  id cannot collide, and a resumed job cannot silently switch account or server.

### Library and versions

- `GET /api/v1/client/user/library` is mapped into the ordinary `CatalogItem`. The local id is
  SHA-256 hex of `serverId + LF + gameId`. `extra` holds `gameId`, `serverId` and `accountId`; no
  token is stored in the queue or catalog.
- Cover, banner and icon objects are fetched with `GET /api/v1/client/object/{id}` into
  `filesDir/stores/drop/media/<serverId>/<accountId>/`, capped at 16 MiB and only when the
  response is an image.
- Versions come from `GET /api/v1/client/game/{gameId}/versions`, details from
  `/version/{versionId}`. The first Windows option with no required content is selected whose
  detail has no emulator and at least one parseable launch. A pinned version (resume) must still be
  offered; it never falls back to "latest".
- The launch command must be one relative `.exe`, optionally quoted, with literal arguments.
  Shell metacharacters, absolute paths, `..`, drive letters and non-`.exe` commands are refused.

### Manifest and depot

- `GET /api/v1/client/game/manifest?version={versionId}` is requested without `previous`, so a
  full manifest is validated before any write.
- The manifest's `manifests`, `fileList`, `installSize` and `downloadSize` are checked for
  overflow, gaps, overlaps and case-insensitive collisions. Only fragments assigned by `fileList`
  to the manifest version being installed are written; every other fragment is still decrypted and
  counted for the chunk hash.
- The canonical fingerprint covers the versions, keys, IVs, checksums, fragments and final file
  versions; it is pinned with the job and rechecked on resume.
- `GET /api/v1/client/depots` gives endpoints. Each endpoint's `/manifest.json` maps game ids to
  versions. Only `https` endpoints with no user info, query or fragment are accepted; the chosen
  host is logged (not the credential). Chunk URLs are
  `<endpoint>/content/{gameId}/{versionId}/{chunkId}` and receive a fresh JWT.
- Redirects are not followed by the Rust chunk client. Kotlin's transport follows same-origin
  redirects only and never forwards the JWT to another origin.

### Chunks and files

- AES-128-CTR with `Ctr64LE<Aes128>`. The counter is a little-endian 64-bit value in IV bytes
  0..8; IV bytes 8..16 are the nonce. The keystream continues across the whole chunk, not per
  fragment. `tests.rs` contains a fixed reference vector produced independently with Python
  `cryptography` (AES-ECB over `LE(counter) || iv[8..]`, including a carry at `u64::MAX`) and never
  taken from Drop.
- The engine reads exactly the sum of fragment lengths. Short EOF, extra bytes, a bad SHA-256, a
  write error or a cancelled flag fail the chunk. Fragment digests are checked again before a
  chunk is marked complete, and every final file is checked after all chunks.
- Paths are normalised and reject empty segments, `.`, `..`, absolute/POSIX/UNC paths, drive
  letters, NUL and control characters, ADS `:`, backslashes, reserved Windows device names,
  trailing dots/spaces, DroidDeck's sidecar/launcher/marker names and case-collisions.
- Writes go only into the job's install folder through resolved contained paths. No symlink is
  followed. After a chunk is written and synced, the checkpoint is replaced atomically
  (`progress.json.tmp` -> `progress.json`). A chunk is complete only after the checkpoint write.
- One chunk is fetched at a time with a 1 MiB stream buffer. The MVP does not use parallel chunk
  downloads, Range requests or a second download manager.

## Persistence and recovery

`filesDir/stores/drop/jobs/<localId>/progress.json`, schema 1:

```json
{
  "schemaVersion": 1,
  "localId": "...",
  "serverId": "...",
  "accountId": "...",
  "gameId": "...",
  "versionId": "...",
  "manifestFingerprint": "...",
  "targetRoot": "/.../Games",
  "installFolder": "/.../Games/Drop/<title>",
  "catalog": { "title": "...", "cover": "...", "sizeBytes": 0 },
  "state": "active",
  "completed": [
    { "versionId": "v1", "chunkId": "c1", "writtenFragments": 2 }
  ]
}
```

The array schema is current. A legacy object map (`<versionId>:<chunkId>` -> number) is still read
so an interrupted pre-release job is not lost. The manifest keys and IVs are never persisted.

On start, `SavedQueue.restore` combines its rows with any journal records the queue JSON does not
contain (a process can die between the journal write and the queue write). A Drop job is restored
paused. A missing account or target volume records a failed row instead of installing; a cancelled
job cleans its scratch and partial folder in a separate cleanup thread and keeps the journal until
the folder is gone. An installed game with the same version removes the stale journal. If the
journal is missing or corrupt, the job is not invented and no verified install is deleted; a fresh
install re-verifies what is on disk.

Pause stops the queue job. Cancel stops the current chunk and then deletes scratch and the partial
folder; the cleanup thread never touches a completed install. A failed chunk keeps every verified
chunk and file; retry starts again only at a checkpoint-safe point. Disk-full, missing-volume,
manifest-change and unsupported-version errors do not delete progress.

## Security notes

- No private key, JWT, AES key, IV, device code or full sensitive URL is logged, queued, put in a
  sidecar or committed. URLs in logs are reduced to their origin/path where they are logged at all.
- TLS is never disabled and no trust-all client exists. An unknown cross-origin depot or redirect
  is refused rather than receiving the account token.
- Credentials for Drop are enforced through `StoreAccounts`' encrypted path; a keystore failure
  fails sign-in closed.
- The install root is created by the shared `StoreInstallRoot`; the Drop engine only writes below
  the folder of its own job and does not set setuid/setgid bits.

## Dependencies and licences

New crates: `ctr 0.9.2` (MIT OR Apache-2.0), which uses the existing `cipher` and `aes` stack.
`reqwest` gains its `blocking` feature (already present; MIT OR Apache-2.0) and the lockfile adds
`futures-io 0.3.34` (MIT OR Apache-2.0) transitively. `tungstenite` and `serde_json` were already
dependencies. No Drop crate, git dependency, vendor tree, binary or asset is included. DroidDeck's
Rust store crate remains `GPL-3.0-or-later`; this document does not give a legal opinion beyond that
provenance statement.

## Open compatibility questions

These are deliberately not guessed around with unsafe fallbacks:

- The exact live response shapes of `auth/initiate`, the authorization WebSocket message, the
  handshake, library pages, version details, the depot `manifest.json` and error bodies still need
  one authorized test server. The client tolerates the documented variants (bare text/JSON code,
  `id`/`userId`, `versions` wrapper, `endpoint`/`url`, `command`/`executable`) but reports a
  missing critical field instead of inventing one.
- Launch command formatting has only the documented "one relative exe plus literal args" subset.
  A server that needs a different execution model is reported as unsupported.
- No end-to-end install, pause/process-kill resume, screenshot parity check or Android-native
  build was possible in this environment: there is no authorized Drop server and the available NDK
  cannot produce the device `.so` here. The Rust unit tests, the Drop Kotlin tests, a `-PskipRust`
  Kotlin compile and `:app:lintVitalRelease` are the evidence collected.

<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# The session token cache

`CompleteSession` keeps a sign-in's tokens (access token, ID token, claims, refresh token) under a session identifier the application chooses; `SessionAccessToken`, `Session` and `RemoveSession` read, refresh and clear them. Everything below is on with no configuration and needs no external service, unless the table says it is opt-in. Nothing that was cached before stops being cached.

## Defaults

| Feature | Default | How to change it |
|---|---|---|
| Encrypted entries in the built-in store | **On**: AES-256-GCM (Go `crypto/aes`, `crypto/cipher`) under a random 32-byte key made when the store is built, held only in this process's memory | — |
| Hashed slot keys | **On**: a store never sees a session identifier, subject, `sid` or address; slots are `HMAC-SHA-256(indexKey, id)`, or SHA-256 for an application store with no key | — |
| Idle timeout | **On**, 24 hours (`sessionIdleTimeoutSec` 86400) | `sessionIdleTimeoutSec`; `0` turns it off |
| Absolute lifetime | **On**, 30 days (`sessionAbsoluteLifetimeSec` 2592000) | `sessionAbsoluteLifetimeSec`; `0` turns it off |
| One refresh per session at a time, compare-and-set write-back | **On** in the built-in stores | — |
| Redaction of tokens, secrets and keys in `fmt` output | **On** | — |
| Wiping of key and plaintext buffers | **On**, best effort (see *Wiping*) | — |
| Removal of cache entries on Shared Signals events | **Off** until the application gives its receiver the relying party: `ReceiverOptions{Client: rp}` or `ReceiverOptions{Cache: rp}` | — |
| A key provider for a shared or persistent store | **Off**: an application store is written as before, in the clear, with one warning | `rp.SetCacheStore(store, provider)` |
| Process hardening (no core dumps, not dumpable, `mlock`) | **Off** | call `oidc.HardenProcess()` / `oidc.LockMemory(buf)` |
| DPoP | unchanged: `dpop` is `auto` (proofs when the provider advertises DPoP) | `dpop`: `always` or `never` |

## Encrypted entries

Each entry the store holds is an envelope, serialised as JSON:

```json
{"v":1,"kid":"…","nonce":"<12 random bytes, base64url>","ct":"<AES-256-GCM ciphertext and tag, base64url>"}
```

A fresh random nonce is drawn for every write. The additional authenticated data is the length-prefixed (4-byte big-endian length, then the bytes) concatenation of `iya-token-cache/v1`, the store namespace (`oidc-session`, `oidc-index`), the hashed slot key and the `kid`, so an envelope copied to another slot, namespace or key id does not open.

What happens when an entry does not open depends on why. **Only a failed authentication tag or a malformed envelope** (altered, moved to another slot, or a plaintext entry from before a key was configured) **deletes the entry**, which then reads as no session: the person signs in again. An envelope under a key id the provider does not know (a rolling rotation where another process already has the new key) is a miss and **is kept**. A provider that fails (a KMS outage) makes the read an error (`OidcError` code `session`) and **keeps the entry**; nothing is deleted while the provider is down. An index entry this process cannot read for either of those reasons is never rewritten by it.

## Stores and key providers

| Store | Encrypted | Keys |
|---|---|---|
| The default `MemorySessionStore` (also what `SetSessionStore(nil)` makes) | yes | its own `RandomCacheKeyProvider`, never exported or printed |
| `SetCacheStore(store, provider)` with an application `CacheStore` (Redis, SQL, …) | yes | `provider`: `NewStaticCacheKeyProvider(keys, currentKid, indexKey)` or the application's own `CacheKeyProvider`, for example one calling a KMS |
| `SetCacheStore(store, nil)` | no — one warning is logged | — |
| `SetSessionStore(store)` with an application `SessionStore` (the interface before this release) | no — one warning is logged | — |

```go
type CacheStore interface {
    Get(slot string) (value []byte, version string, err error) // nil value: absent
    Set(slot string, value []byte) error
    Delete(slot string) error
}
// Optional, and strongly recommended for a store several processes share.
type CompareAndSetter interface {
    CompareAndSet(slot, expectedVersion string, next []byte) (bool, error) // "" = absent, nil = delete
}
type CacheKeyProvider interface {
    Current() (kid string, key []byte, err error)
    ByID(kid string) ([]byte, error) // nil, nil: unknown id
    IndexKey() ([]byte, error)       // stable; changing it signs everybody in again
}
```

No KMS or store SDK is a dependency of the library: an application that wants one implements `CacheKeyProvider` or `CacheStore` with it.

**Rotation.** New entries are written with `Current()`; an entry is read with the key its `kid` names, so entries under the previous key stay readable until they expire. Roll a new key out to every process (in `ByID`) before any process makes it `Current()`; a process that meets an id it does not hold yet treats that entry as a miss and leaves it. Keep a retired key in the provider for the absolute lifetime (30 days by default), then remove it.

**Several processes.** Give every process the same keys and index key, and the same store.

**Upgrading changes slot keys.** An application `SessionStore` used to be keyed by the session identifier itself; it is now keyed by a hash of it, and moving to `SetCacheStore` or changing the index key changes the slots again. Existing sessions in a persistent store sign in once more after the upgrade. Entries written before the upgrade carry no lifetimes; theirs start at the first read.

## Lifetimes

Each entry carries `CreatedAt` and `LastUsedAt` (`Login` fields). At every read an entry past `sessionAbsoluteLifetimeSec` since it was created, or not read for `sessionIdleTimeoutSec`, is deleted and reported as no session. There are no timers: the check is at the read. `LastUsedAt` is written back at most once a minute, by compare-and-set, so reads stay cheap. The built-in memory store keeps its size bound (100 000 slots by default, `NewMemoryCacheStore(n)`), applied at the insert: the oldest slot goes, found from plaintext insertion metadata in amortised O(1), nothing decrypted. Its versions never repeat, even after a slot is deleted and written again, so a refresh that read an entry later revoked and signed in again never writes over the new sign-in. The random key of a `MemorySessionStore` belongs to the store: relying parties given the same store share it.

## Refresh

* In one process, one refresh per session runs at a time; callers that arrive meanwhile wait and get its result.
* The refreshed tokens are written by compare-and-set against the version the refresh started from, so a session signed out or revoked meanwhile, by any process, is never written back. A last-use write by another process is written over; a rotation by another process is kept.
* If the provider answers `invalid_grant` for the refresh token just sent, the store is re-read (a few times over a fraction of a second): if another process has already rotated the token, its tokens are used; otherwise the entry is deleted and the session is signed out.
* An application `CacheStore` without `CompareAndSet`, and an application `SessionStore`, get read-check-write under this process's lock instead. Another process can interleave with that; implement `CompareAndSet` for a shared store.

## Revocation on Shared Signals events

Once the receiver is given the relying party (`ReceiverOptions{Client: rp}`, or `Cache: rp` when the transmitter is called with other credentials), these events remove the cache entries of their subject, through the store, so every process sharing it loses them:

| Event | Entries removed |
|---|---|
| CAEP `session-revoked` | the provider session's (`sid`) when the subject names one; otherwise every session of the subject |
| CAEP `credential-change`, `token-claims-change` | every session of the subject (the next `SessionAccessToken` signs in again) |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, `identifier-changed` | every session of the subject |

A subject is matched by `sub` (an `iss_sub` from this provider), else by email address. `CacheRevocationEvents` lists them. `identifier-changed` is not in `DefaultEventsRequested`; name it in `EventsRequested` to receive it. What the receiver already did (ending local sessions on `EndOn`, `onEndSessions`, handlers) is unchanged. `rp.RevokeCachedSessions(sid, sub, email, onlySession)` does the same for an application that receives events another way. The index behind it lives in the store (`oidc-index` slots, encrypted like the entries); an application `SessionStore` has none, so with one only the receiver's own `SessionIndex` (this process's sessions) applies.

## Redaction

`Login`, `Access`, `Transaction`, `RelyingParty`, the DPoP and signing keys, the key providers and the stores implement `fmt.Formatter`, `String` and `GoString`: `%v`, `%+v`, `%#v`, `%s` and `%q` print `[redacted]` in place of every token, the session identifier, the PKCE verifier, nonce and state, and print no secret or key at all. JSON is deliberately not redacted, because an application `SessionStore` may serialise `Login` with `encoding/json`. No log line or error message of the library carries a token, secret or key.

## Wiping

Go cannot guarantee that no copy of a value remains: strings are immutable and the runtime may move memory. As a best effort the library overwrites plaintext buffers after encrypting and decrypting, the old value of a slot the memory store replaces or removes, and `RandomCacheKeyProvider.Destroy()` overwrites its keys.

## Process hardening (opt-in)

`oidc.HardenProcess()` sets `RLIMIT_CORE` to 0 and, on Linux, `prctl(PR_SET_DUMPABLE, 0)`. `oidc.LockMemory(buf)` calls `mlock`. The library never calls either: both change the whole host process.

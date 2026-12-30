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

**The `CompareAndSet` contract.** The versions are the whole of the guarantee, so a store's versions must be non-empty whenever the slot is held (`""` means absent and nothing else), and must never be reused for a slot, not even after the slot is deleted and written again. A per-key counter that starts again at 1 when the key is re-created (a Redis `INCR` on a key deleted with the session, for example) gives ABA: a refresh that read version 1 before a sign-out would write over the next person's sign-in, which is version 1 again. Use a random value per write, or a counter that outlives the key (a store-wide sequence, a row version that is never reset).

**Bounding a store.** The store holds two kinds of slot: sessions (`oidc-session/…`) and the revocation index (`oidc-index/…`). A store that bounds itself should count and evict sessions only, and never drop an index slot while a session it names is held, or that session can no longer be revoked by a Shared Signals event.

**Upgrading changes slot keys.** An application `SessionStore` used to be keyed by the session identifier itself; it is now keyed by a hash of it, and moving to `SetCacheStore` or changing the index key changes the slots again. Existing sessions in a persistent store sign in once more after the upgrade. Entries written before the upgrade carry no creation time: the first read stamps `FirstSeenAt`, sealed in the entry and kept on refresh, and their absolute lifetime and idle timeout count from then.

## Lifetimes

Each entry carries `CreatedAt` and `LastUsedAt` (`Login` fields). At every read an entry past `sessionAbsoluteLifetimeSec` since it was created, or not read for `sessionIdleTimeoutSec`, is deleted and reported as no session. There are no timers: the check is at the read. `LastUsedAt` is written back at most once a minute, by compare-and-set, so reads stay cheap. The built-in memory store keeps its size bound (100 000 sessions by default, `NewMemoryCacheStore(n)`), applied at the insert: an expired session goes first (the store keeps when each session expires as plaintext metadata, in a heap), then the oldest, found from plaintext insertion metadata in amortised O(1), nothing decrypted, and the index entries that name it go with it. Index slots are neither counted nor evicted; each goes when the last session it names goes. As a backstop, once index slots pass four per session allowed (a live session is filed under at most three), the index slots naming only sessions that are gone are swept out, at most 1 000 index slots per sign-in from where the last sign-in stopped; a session slot the sweep took out is read again and put back if a sign-in has filed it meanwhile. Its versions never repeat, even after a slot is deleted and written again, so a refresh that read an entry later revoked and signed in again never writes over the new sign-in. The random key of a `MemorySessionStore` belongs to the store: relying parties given the same store share it.

## Refresh

* In one process, one refresh per session runs at a time; callers that arrive meanwhile wait and get its result.
* The refreshed tokens are written by compare-and-set against the version the refresh started from, so a session signed out or revoked meanwhile, by any process, is never written back. A last-use write by another process is written over; a rotation by another process is kept.
* If the provider answers `invalid_grant` for the refresh token just sent, the store is re-read (a few times over a fraction of a second): if another process has already rotated the token, its tokens are used; otherwise the entry is deleted and the session is signed out.
* Any other failure (the network, a server error, an OAuth error that is not `invalid_grant`) is returned and the session is kept as it was, for the next call to try again.
* An application `CacheStore` without `CompareAndSet`, and an application `SessionStore`, get read-check-write under this process's lock instead. Another process can interleave with that; implement `CompareAndSet` for a shared store.

## Revocation on Shared Signals events

Once the receiver is given the relying party (`ReceiverOptions{Client: rp}`, or `Cache: rp` when the transmitter is called with other credentials), these events remove the cache entries of their subject, through the store, so every process sharing it loses them:

| Event | Entries removed |
|---|---|
| CAEP `session-revoked` | the provider session's (`sid`) when the subject names one; otherwise every session of the subject |
| Any other event below whose subject names a `sid` as well as the person (a `complex` subject) | every session of the person: only `session-revoked` is narrowed to one provider session |
| Any other event below whose subject names only a `sid` | every session of each person who owns a session filed under that `sid`; only when no owner is known, the sessions of that `sid` |
| CAEP `credential-change`, `token-claims-change` | every session of the subject (the next `SessionAccessToken` signs in again) |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, `identifier-changed` | every session of the subject |

A subject is matched by `sub` (an `iss_sub` from this provider), else by email address; an email is matched only when verified (`email_verified` true in the sign-in's claims). Before a session is removed it is opened and checked to still belong to the subject, so an index entry that outlived its session (the handle signed out and used again by someone else) never removes another person's session. A session leaves the index when it is signed out, replaced under its handle, expired, refused at refresh or evicted. A sign-in writes the index first, then the session, then checks that the index still names it; one whose session cannot be filed fails, and the session is not kept, because nothing could revoke it.

**A removal that fails is taken again.** When removing an event's cached sessions fails (a store error, a key this process does not hold, contention), the SET is neither acknowledged nor refused, so the transmitter delivers it again, and only the removal is retried (ending local sessions and the handlers are not run twice). Fifteen minutes after the first failure the SET is refused, the failure is logged once at error level with the SET's `jti`, its events and the cause, and the removal (its event, subject and time) is kept in this process and tried again at each poll, at most 100 of them or for 2 seconds per poll, starting where the last poll stopped (what was tried and still fails goes to the back); one log line says so when the budget leaves removals waiting, not one per poll. Up to 10,000 removals are kept, the oldest dropped first with a log line; up to 10,000 SETs wait for a retry, and one pushed out to make room is treated as past the fifteen minutes. A SET whose event is more than fifteen minutes old (by its `iat`, or its arrival when earlier) is past the bound at once. An application's own sign-out (`RemoveSession`) never fails on a key problem: the slot is deleted without being decrypted. A removal pass goes on past a session it cannot read (a key this process does not hold) and reports the failure once at the end. Within the fifteen minutes such a session is never deleted: the removal fails and the SET is delivered again. Each sign-in carries a marker, `Login.Generation`, set once when it is kept and kept by every later write of that session (a read's touch, a refresh); it is in the clear in the entry and bound into its additional data. Past the fifteen minutes, the kept removal deletes, by compare-and-set over the version read, only the sessions the first failure could not read that still carry the marker they had then; a newer sign-in in the slot is kept, and a session it still cannot read no longer fails the removal. The capture is the first attempt that read the person's list: when the first failure could not read it, nothing is captured and the removal stays pending, past the fifteen minutes too, until an attempt reads it. A kept removal is dropped, with one log line, at its deadline: the later of the end of the fifteen minutes and the time it was kept, plus the sessions' absolute lifetime (30 days without one) and a minute, when every session it could name has expired; a later listing that becomes the capture moves the deadline out again from then. An entry written before the marker existed gets one at its first read by a process that holds its key (on a store without `CompareAndSet` that stamp has the same read-check-write caveat as every other write, below); until then it is never deleted this way. A SET still waiting for redelivery fifteen minutes after its first failure is given up on at the next poll, within the same budget.

**A removal ends only sessions that existed at the event.** It removes sessions created no later than a minute after the earlier of the SET's `iat` and its arrival (the arrival of its first failed delivery, for a retry). A sign-in after the event is not one it names. A session whose creation time is not known counts as created before. `CreatedAt` is the sign-in time, kept on refresh and sealed in the entry; it is never set at a read, and `FirstSeenAt` (which an entry written before it was recorded gets at its first read) counts for the lifetimes only, never for this rule. Each removal is checked against the version read: a session written meanwhile is read again and judged again. A session this process cannot open with a key it holds is not removed, and the SET is tried again.

**The application's callback runs after the library's removals.** When an event ends local sessions, the receiver untracks them and removes them from the cache first, and then calls `onEndSessions`, which finds them already gone. A callback that panics is logged and the SET is still acknowledged. When one session's removal fails after others succeeded, the callback is called with the ones removed (they have left the index, so a later delivery would not name them), the SET is left to be delivered again, and the retry that removes the rest tells the callback of those.

The same rule holds for the sessions the receiver ends itself (`EndOn`, `onEndSessions`): only CAEP `session-revoked` is narrowed to the provider session its subject names; every other event ends all of the person's sessions. `CacheRevocationEvents` lists them. `identifier-changed` is not in `DefaultEventsRequested`; name it in `EventsRequested` to receive it. What the receiver already did (ending local sessions on `EndOn`, `onEndSessions`, handlers) is unchanged. `rp.RevokeCachedSessions(sid, sub, email, onlySession)` does the same for an application that receives events another way. The index behind it lives in the store (`oidc-index` slots, encrypted like the entries); an application `SessionStore` has none, so with one only the receiver's own `SessionIndex` (this process's sessions) applies. That `SessionIndex` is held sealed in memory as well, under random keys of its own, and its table and lookups are keyed by HMAC; a session it hands back is its JSON form (numbers as `float64`, `expires_at` as Unix seconds).

## Upgrade effects

* **The built-in memory store is bounded.** Before this release it had no bound; it now holds at most 100 000 sessions (`NewMemoryCacheStore(n)` for another bound, used through `SetCacheStore`). Past the bound the oldest session is evicted and that user signs in again. Index slots do not count against it.
* **Applications already passing `ReceiverOptions.Client` start removing cached tokens.** A receiver given the relying party as `Client` now also removes, through the store, the cached sessions of every event in `CacheRevocationEvents`, including CAEP `credential-change` and `token-claims-change`, after which the next `SessionAccessToken` for that person signs in again. To keep the receiver from touching the cache, do not give it the relying party, or remove those events from `EventsRequested`.
* **Lifetimes.** Sessions now end 24 hours after their last use and 30 days after the sign-in (see *Lifetimes*); entries written before the upgrade have no creation time, so only the idle timeout applies to them, from the first read.
* **`onEndSessions` runs after the library's removals**, and is called with only the sessions removed when a removal fails part way.

## Redaction

`Login`, `Access`, `Transaction`, `RelyingParty`, the DPoP and signing keys, the key providers and the stores implement `fmt.Formatter`, `String` and `GoString`: `%v`, `%+v`, `%#v`, `%s` and `%q` print `[redacted]` in place of every token, the session identifier, the PKCE verifier, nonce and state, and print no secret or key at all. JSON is deliberately not redacted, because an application `SessionStore` may serialise `Login` with `encoding/json`. No log line or error message of the library carries a token, secret or key.

## Wiping

Go cannot guarantee that no copy of a value remains: strings are immutable and the runtime may move memory. As a best effort the library overwrites plaintext buffers after encrypting and decrypting, the old value of a slot the memory store replaces or removes, and `RandomCacheKeyProvider.Destroy()` overwrites its keys.

## Process hardening (opt-in)

`oidc.HardenProcess()` sets `RLIMIT_CORE` to 0 and, on Linux, `prctl(PR_SET_DUMPABLE, 0)`. `oidc.LockMemory(buf)` calls `mlock`. The library never calls either: both change the whole host process.

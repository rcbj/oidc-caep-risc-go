// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SessionRefreshMargin is how much life a cached access token must have left
// for SessionAccessToken to return it without a refresh.
const SessionRefreshMargin = 30.0

// The session cache's default lifetimes, in seconds: sessionIdleTimeoutSec
// and sessionAbsoluteLifetimeSec in the configuration, 0 turning one off.
const (
	DefaultSessionIdleTimeoutSec      = 24 * 3600.0
	DefaultSessionAbsoluteLifetimeSec = 30 * 24 * 3600.0
)

// lastUsedEvery is how stale an entry's LastUsedAt may be before a read
// writes it back, so reads stay cheap.
const lastUsedEvery = 60.0

// maxIndexedSessions bounds one subject's, sid's or address's index entry.
const maxIndexedSessions = 256

const (
	sessionNamespace = "oidc-session"
	indexNamespace   = "oidc-index"
)

// SessionStore holds the tokens of completed sign-ins. Get answers nil and no
// error for a session it does not hold.
//
// The library keys an application SessionStore by an opaque slot (a hash of
// the session identifier), never by the identifier itself, and writes Login
// values as they are: such a store holds them in the clear, and the library
// says so once in the log. To have a shared store hold only encrypted
// entries, implement CacheStore and call SetCacheStore with a
// CacheKeyProvider.
type SessionStore interface {
	Get(sessionID string) (*Login, error)
	Set(sessionID string, login *Login) error
	Delete(sessionID string) error
}

// MemorySessionStore is the default store: this process's memory, every
// entry encrypted with AES-256-GCM under a random key made when the store
// is built and held only in memory, under an HMAC of the session identifier.
// Its own Get, Set and Delete take the identifier the application chose.
type MemorySessionStore struct {
	cache *sessionCache
	bytes *MemoryCacheStore
}

func NewMemorySessionStore() *MemorySessionStore {
	keys, err := NewRandomCacheKeyProvider()
	if err != nil {
		// crypto/rand does not fail on any platform Go supports.
		panic("oidc: no random cache key: " + err.Error())
	}
	bytes := NewMemoryCacheStore(0)
	return &MemorySessionStore{bytes: bytes, cache: newByteCache(bytes, keys)}
}

func (m *MemorySessionStore) Get(sessionID string) (*Login, error) {
	login, _, err := m.cache.load(sessionID)
	return login, err
}

func (m *MemorySessionStore) Set(sessionID string, login *Login) error {
	return m.cache.save(sessionID, login)
}

func (m *MemorySessionStore) Delete(sessionID string) error {
	return m.cache.remove(sessionID)
}

// Len is the number of sessions held.
func (m *MemorySessionStore) Len() int {
	return m.bytes.countPrefix(sessionNamespace + "/")
}

func (m *MemorySessionStore) String() string { return "MemorySessionStore{[redacted]}" }

func (m *MemorySessionStore) GoString() string { return m.String() }

func (m *MemoryCacheStore) countPrefix(prefix string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for slot := range m.entries {
		if strings.HasPrefix(slot, prefix) {
			n++
		}
	}
	return n
}

// sessionCache is the one way the relying party reads and writes sessions:
// over a CacheStore (encrypted when it has keys), or over an application's
// SessionStore.
type sessionCache struct {
	bytes  CacheStore
	cas    CompareAndSetter
	codec  cacheCodec
	legacy SessionStore
	// plain is why entries are written in the clear, for the one warning.
	plain string
	// mu serialises, without CompareAndSet, the read-check-write of an
	// entry in this process.
	mu sync.Mutex
	// memory is the store when it is a MemoryCacheStore; unlisten removes
	// this cache's eviction listener from it.
	memory   *MemoryCacheStore
	unlisten func()
	// lifetimes are the relying party's, for the expiry the memory store
	// evicts by first; unset notes none.
	lifetimes atomic.Pointer[func() (float64, float64)]
	// sweeping is set while one index sweep runs; sweepQueue is the index
	// slots that sweep has still to look at, read and written only while
	// sweeping is held.
	sweeping   atomic.Bool
	sweepQueue []string
}

func newByteCache(store CacheStore, keys CacheKeyProvider) *sessionCache {
	cache := &sessionCache{bytes: store, codec: cacheCodec{keys: keys}}
	cache.cas, _ = store.(CompareAndSetter)
	if memory, ok := store.(*MemoryCacheStore); ok {
		// A session the bound evicts leaves the index with it.
		cache.memory = memory
		cache.unlisten = memory.onEvict(cache.evicted)
	}
	if keys == nil {
		cache.plain = "SetCacheStore was given no CacheKeyProvider: session cache entries are stored unencrypted; pass one (NewStaticCacheKeyProvider, or your KMS) to encrypt them"
	}
	return cache
}

func newLegacyCache(store SessionStore) *sessionCache {
	return &sessionCache{legacy: store, plain: "the session store is an application SessionStore: its entries are stored unencrypted; use SetCacheStore with a CacheKeyProvider to encrypt them"}
}

func (c *sessionCache) slot(id string) (string, error) {
	return c.codec.slot(sessionNamespace, id)
}

// load reads a session. An entry that does not open is deleted and is no
// session, never an error.
func (c *sessionCache) load(id string) (*Login, string, error) {
	slot, err := c.slot(id)
	if err != nil {
		return nil, "", err
	}
	return c.loadSlot(slot)
}

func (c *sessionCache) loadSlot(slot string) (*Login, string, error) {
	if c.legacy != nil {
		login, err := c.legacy.Get(slot)
		if err != nil || login == nil {
			return nil, "", err
		}
		copied := *login
		return &copied, legacyVersion(&copied), nil
	}
	data, version, err := c.bytes.Get(slot)
	if err != nil || data == nil {
		return nil, "", err
	}
	var login Login
	switch err := c.codec.open(sessionNamespace, slot, data, &login); err {
	case nil:
		return &login, version, nil
	case errCacheEntry:
		// Altered, moved or malformed: delete it, over the version read.
		_, _ = c.swapSlot(slot, version, nil)
		return nil, "", nil
	case errCacheUnknownKey:
		// Written under a key this process has not been given yet: a
		// miss, and the entry stays for the processes that hold the key.
		return nil, "", nil
	default:
		return nil, "", err
	}
}

// legacyVersion stands in for a version in a store that has none: the
// tokens and the last use, which every write the library makes changes.
func legacyVersion(login *Login) string {
	return login.AccessToken + "\x00" + login.RefreshToken + "\x00" + sprint(login.LastUsedAt)
}

func (c *sessionCache) save(id string, login *Login) error {
	slot, err := c.slot(id)
	if err != nil {
		return err
	}
	if c.legacy != nil {
		copied := *login
		return c.legacy.Set(slot, &copied)
	}
	data, err := c.codec.seal(sessionNamespace, slot, login)
	if err != nil {
		return err
	}
	if err := c.bytes.Set(slot, data); err != nil {
		return err
	}
	c.noteExpiry(slot, login)
	return nil
}

func (c *sessionCache) setLifetimes(fn func() (float64, float64)) {
	c.lifetimes.Store(&fn)
}

// noteExpiry tells the memory store when a session it now holds expires.
func (c *sessionCache) noteExpiry(slot string, login *Login) {
	lifetimes := c.lifetimes.Load()
	if c.memory == nil || lifetimes == nil || login == nil {
		return
	}
	idle, absolute := (*lifetimes)()
	at := 0.0
	if began := lifetimeStart(login); absolute > 0 && began > 0 {
		at = began + absolute
	}
	if idle > 0 && login.LastUsedAt > 0 && (at == 0 || login.LastUsedAt+idle < at) {
		at = login.LastUsedAt + idle
	}
	c.memory.noteExpiry(slot, at)
}

// remove deletes a session and its index entries, so a later session
// under the same handle is never revoked for this one's subject.
func (c *sessionCache) remove(id string) error {
	slot, err := c.slot(id)
	if err != nil {
		return err
	}
	// A sign-out never fails on a key problem: the slot is deleted without
	// being decrypted. The session is read only to take it out of the
	// index; when it cannot be read (a key provider that fails, a key this
	// process does not hold, a damaged entry), or the index cannot be
	// updated, the index entries are left to the backstop sweep and to the
	// check every revocation makes before it removes anything.
	login, _, readErr := c.loadSlot(slot)
	if err := c.removeSlot(slot); err != nil {
		return err
	}
	if readErr == nil {
		_ = c.indexDrop(login, slot)
	}
	return nil
}

func (c *sessionCache) removeSlot(slot string) error {
	if c.legacy != nil {
		return c.legacy.Delete(slot)
	}
	return c.bytes.Delete(slot)
}

// swap writes next (nil: delete) only over the version read. Without
// CompareAndSet it reads, checks and writes under this process's lock,
// which another process can interleave with (docs/token-cache.md).
func (c *sessionCache) swap(id, version string, next *Login) (bool, error) {
	slot, err := c.slot(id)
	if err != nil {
		return false, err
	}
	return c.swapSlot(slot, version, next)
}

func (c *sessionCache) swapSlot(slot, version string, next *Login) (bool, error) {
	if c.legacy == nil && c.cas != nil {
		var data []byte
		if next != nil {
			sealed, err := c.codec.seal(sessionNamespace, slot, next)
			if err != nil {
				return false, err
			}
			data = sealed
		}
		wrote, err := c.cas.CompareAndSet(slot, version, data)
		if wrote && next != nil {
			c.noteExpiry(slot, next)
		}
		return wrote, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var current string
	if c.legacy != nil {
		held, err := c.legacy.Get(slot)
		if err != nil {
			return false, err
		}
		if held != nil {
			current = legacyVersion(held)
		}
	} else {
		data, v, err := c.bytes.Get(slot)
		if err != nil {
			return false, err
		}
		if data != nil {
			current = v
		}
	}
	if current != version {
		return false, nil
	}
	if next == nil {
		return true, c.removeSlot(slot)
	}
	if c.legacy != nil {
		copied := *next
		return true, c.legacy.Set(slot, &copied)
	}
	data, err := c.codec.seal(sessionNamespace, slot, next)
	if err != nil {
		return false, err
	}
	if err := c.bytes.Set(slot, data); err != nil {
		return false, err
	}
	c.noteExpiry(slot, next)
	return true, nil
}

// The secondary indexes: subject, provider session (sid) and address, each
// to the slots of its sessions, kept in the store so a Shared Signals event
// received by one process clears the sessions every process made. An
// application SessionStore has none; the receiver's own SessionIndex then
// finds this process's sessions only.

func indexInputs(login *Login) []string {
	var out []string
	if login.Subject != "" {
		out = append(out, "sub\x00"+login.Subject)
	}
	if login.SID != "" {
		out = append(out, "sid\x00"+login.SID)
	}
	if email := verifiedEmail(login); email != "" {
		out = append(out, "email\x00"+strings.ToLower(email))
	}
	return out
}

type indexEntry struct {
	Slots []string `json:"slots"`
}

func (c *sessionCache) indexed() bool { return c.legacy == nil }

// indexAdd records sessionSlot under each of the login's identifiers,
// dropping slots whose session has gone.
func (c *sessionCache) indexAdd(login *Login, sessionSlot string) error {
	if !c.indexed() {
		return nil
	}
	for _, input := range indexInputs(login) {
		if err := c.indexUpdate(input, func(slots []string) []string {
			// Slots are not pruned here: the index is written before its
			// session, so a slot whose session is absent may be a sign-in
			// in flight. Only at the cap are absent ones dropped, oldest
			// first; a live session is never trimmed.
			kept := []string{}
			for _, slot := range slots {
				if slot != sessionSlot {
					kept = append(kept, slot)
				}
			}
			if len(kept) >= maxIndexedSessions {
				live := []string{}
				for i, slot := range kept {
					if len(kept)-i+len(live) < maxIndexedSessions {
						live = append(live, kept[i:]...)
						break
					}
					if data, _, err := c.bytes.Get(slot); err != nil || data != nil {
						live = append(live, slot)
					}
				}
				kept = live
			}
			return append(kept, sessionSlot)
		}); err != nil {
			return err
		}
	}
	return nil
}

func (c *sessionCache) indexSlots(input string) ([]string, string, string, error) {
	slot, err := c.codec.slot(indexNamespace, input)
	if err != nil {
		return nil, "", "", err
	}
	data, version, err := c.bytes.Get(slot)
	if err != nil {
		return nil, "", "", err
	}
	if data == nil {
		return nil, slot, "", nil
	}
	var entry indexEntry
	switch err := c.codec.open(indexNamespace, slot, data, &entry); err {
	case nil:
	case errCacheEntry:
		// Altered or malformed: it is rewritten whole by the next update.
		entry.Slots = nil
	default:
		// The provider failed, or another process wrote it under a key
		// this one has not been given yet: never rewrite an index this
		// process could not read, or the other process's sessions would
		// fall out of it.
		return nil, "", "", err
	}
	return entry.Slots, slot, version, nil
}

func (c *sessionCache) indexUpdate(input string, change func([]string) []string) error {
	if c.cas == nil {
		// Without CompareAndSet, the read, the change and the write are
		// one step under this process's lock, or two sign-ins at once
		// would each write the index over the other's.
		c.mu.Lock()
		defer c.mu.Unlock()
	}
	for attempt := 0; attempt < 32; attempt++ {
		slots, slot, version, err := c.indexSlots(input)
		if err != nil {
			return err
		}
		next := change(slots)
		var data []byte
		if len(next) > 0 {
			data, err = c.codec.seal(indexNamespace, slot, indexEntry{Slots: next})
			if err != nil {
				return err
			}
		}
		if c.cas != nil {
			if version == "" && data == nil {
				return nil
			}
			wrote, err := c.cas.CompareAndSet(slot, version, data)
			if err != nil {
				return err
			}
			if wrote {
				return nil
			}
			continue
		}
		if data == nil {
			err = c.bytes.Delete(slot)
		} else {
			err = c.bytes.Set(slot, data)
		}
		return err
	}
	return errCode("session", "the session index changed too often to update")
}

// indexDrop takes sessionSlot out of the index entry of each of the
// login's identifiers: at sign-out, when a session is overwritten, expired,
// refused or evicted, so no index entry outlives the session it names.
func (c *sessionCache) indexDrop(login *Login, sessionSlot string, except ...string) error {
	if !c.indexed() || login == nil {
		return nil
	}
	var first error
	for _, input := range indexInputs(login) {
		if containsString(except, input) {
			continue
		}
		err := c.indexUpdate(input, func(slots []string) []string {
			kept := []string{}
			for _, slot := range slots {
				if slot != sessionSlot {
					kept = append(kept, slot)
				}
			}
			return kept
		})
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}

// evicted is told by a MemoryCacheStore of a session its bound evicted.
func (c *sessionCache) evicted(slot string, value []byte) {
	if !strings.HasPrefix(slot, sessionNamespace+"/") {
		return
	}
	var login Login
	if c.codec.open(sessionNamespace, slot, value, &login) != nil {
		return
	}
	_ = c.indexDrop(&login, slot)
}

// sweepIndex is the memory store's backstop. An index slot can outlive
// every session it names (an evicted value that did not open, an index
// update that failed, a tampered entry, a sign-out that could not read
// the session); once index slots pass indexBackstop per session allowed,
// the slots naming only sessions that are gone are dropped, and the
// others rewritten without them. One sweep runs at a time; it costs one
// pass, and the bound it restores is at least max orphans away from the
// next one.
func (c *sessionCache) sweepIndex() {
	if c.memory == nil || !c.sweeping.CompareAndSwap(false, true) {
		return
	}
	defer c.sweeping.Store(false)
	if len(c.sweepQueue) == 0 {
		if !c.memory.indexOverBackstop() {
			return
		}
		c.sweepQueue = c.memory.indexSlotList()
	}
	// At most sweepBatch index slots per call, from where the last call
	// stopped, so no one sign-in pays for the whole pass.
	batch := c.sweepQueue
	if len(batch) > sweepBatch {
		batch = batch[:sweepBatch]
	}
	c.sweepQueue = c.sweepQueue[len(batch):]
	for _, slot := range batch {
		data, version, err := c.bytes.Get(slot)
		if err != nil || data == nil {
			continue
		}
		var entry indexEntry
		switch c.codec.open(indexNamespace, slot, data, &entry) {
		case nil:
		case errCacheEntry:
			_, _ = c.memory.CompareAndSet(slot, version, nil)
			continue
		default:
			continue
		}
		kept := []string{}
		for _, session := range entry.Slots {
			if held, _, err := c.bytes.Get(session); err != nil || held != nil {
				kept = append(kept, session)
			}
		}
		if len(kept) == len(entry.Slots) {
			continue
		}
		var next []byte
		if len(kept) > 0 {
			if next, err = c.codec.seal(indexNamespace, slot, indexEntry{Slots: kept}); err != nil {
				continue
			}
		}
		if wrote, _ := c.memory.CompareAndSet(slot, version, next); !wrote {
			continue
		}
		// A sign-in writes the index, then its session: a slot that was
		// absent at the read above may hold a session now. Each dropped
		// slot is read again and put back if it is filed under this one.
		for _, session := range entry.Slots {
			if containsString(kept, session) {
				continue
			}
			c.fileAgain(session, slot)
		}
	}
}

// sweepBatch is how many index slots one sweepIndex call looks at.
var sweepBatch = 1000

// fileAgain puts sessionSlot back in the index slot indexSlot when the
// session it now holds is filed under it.
func (c *sessionCache) fileAgain(sessionSlot, indexSlot string) {
	data, _, err := c.bytes.Get(sessionSlot)
	if err != nil || data == nil {
		return
	}
	var login Login
	if c.codec.open(sessionNamespace, sessionSlot, data, &login) != nil {
		return
	}
	for _, input := range indexInputs(&login) {
		if slot, err := c.codec.slot(indexNamespace, input); err != nil || slot != indexSlot {
			continue
		}
		_ = c.indexUpdate(input, func(current []string) []string {
			if containsString(current, sessionSlot) {
				return current
			}
			return append(current, sessionSlot)
		})
	}
}

// indexNames says whether every index entry of the login names slot.
func (c *sessionCache) indexNames(login *Login, slot string) (bool, error) {
	if !c.indexed() {
		return true, nil
	}
	for _, input := range indexInputs(login) {
		slots, _, _, err := c.indexSlots(input)
		if err != nil {
			return false, err
		}
		if !containsString(slots, slot) {
			return false, nil
		}
	}
	return true, nil
}

// lifetimeStart is when a session's absolute lifetime began: its sign-in,
// or for an entry kept before that was recorded, its first read here.
func lifetimeStart(login *Login) float64 {
	if login.CreatedAt > 0 {
		return login.CreatedAt
	}
	return login.FirstSeenAt
}

// createdBy says whether a session was created at or before notAfter (0:
// no limit). A session whose creation time is not known counts as created
// before.
func createdBy(login *Login, notAfter float64) bool {
	return notAfter <= 0 || login.CreatedAt <= 0 || login.CreatedAt <= notAfter
}

// removeCreatedBy deletes the session under id if it was created at or
// before notAfter, over the version read. An entry this process cannot
// open with a key it holds is not known to be outside the event, so it is
// an error to try again, never a success.
func (c *sessionCache) removeCreatedBy(id string, notAfter float64) error {
	slot, err := c.slot(id)
	if err != nil {
		return err
	}
	for attempt := 0; attempt < 8; attempt++ {
		var login *Login
		var version string
		if c.legacy != nil {
			held, v, err := c.loadSlot(slot)
			if err != nil {
				return err
			}
			login, version = held, v
		} else {
			data, v, err := c.bytes.Get(slot)
			if err != nil {
				return err
			}
			if data == nil {
				return nil
			}
			var opened Login
			switch err := c.codec.open(sessionNamespace, slot, data, &opened); err {
			case nil:
				login, version = &opened, v
			case errCacheEntry:
				_, err := c.swapSlot(slot, v, nil)
				return err
			default:
				return &unreadError{entries: []unreadEntry{{slot: slot, gen: envelopeGen(data)}}}
			}
		}
		if login == nil || !createdBy(login, notAfter) {
			return nil
		}
		gone, err := c.dropSession(slot, version, login)
		if err != nil || gone {
			return err
		}
		// Written meanwhile: read it again.
	}
	return errCode("session", "the session changed too often to remove")
}

// dropSession deletes a session over the version read and, if it was
// deleted, takes it out of the index.
func (c *sessionCache) dropSession(slot, version string, login *Login) (bool, error) {
	gone, err := c.swapSlot(slot, version, nil)
	if err != nil || !gone {
		return gone, err
	}
	return true, c.indexDrop(login, slot)
}

// revokeOwnersOf is an account-wide revocation whose subject names only
// the provider session sid: every session of each person who owns a
// session filed under sid goes, and then what is left under sid (the
// sessions with no owner known).
func (c *sessionCache) revokeOwnersOf(sid string, notAfter float64) (int, error) {
	if !c.indexed() {
		return 0, nil
	}
	slots, _, _, err := c.indexSlots("sid\x00" + sid)
	if err != nil {
		return 0, &listError{err: err}
	}
	var problem error
	var unread []unreadEntry
	owners := []string{}
	for _, slot := range slots {
		data, _, err := c.bytes.Get(slot)
		if err != nil {
			problem = err
			continue
		}
		if data == nil {
			continue
		}
		var login Login
		switch c.codec.open(sessionNamespace, slot, data, &login) {
		case nil:
		case errCacheEntry:
			continue
		default:
			// Its owner is not known here: whoever it is, their other
			// sessions may be left, so the event is to be tried again.
			unread = append(unread, unreadEntry{slot: slot, gen: envelopeGen(data)})
			continue
		}
		if login.SID != sid {
			continue
		}
		owner := ""
		if login.Subject != "" {
			owner = "sub\x00" + login.Subject
		} else if email := verifiedEmail(&login); email != "" {
			owner = "email\x00" + strings.ToLower(email)
		}
		if owner != "" && !containsString(owners, owner) {
			owners = append(owners, owner)
		}
	}
	removed := 0
	problem = withUnread(problem, unread)
	for _, owner := range append(owners, "sid\x00"+sid) {
		n, err := c.indexRemove(owner, notAfter)
		removed += n
		problem = mergeRevokeErr(problem, err)
	}
	return removed, problem
}

// unreadEntry is a session slot a removal could not open, with the
// sign-in marker it carried then.
type unreadEntry struct {
	slot, gen string
}

// unreadError is a removal that found sessions it could not open (a key
// this process does not hold, a provider that failed), and perhaps another
// error as well. It is errRevokeUnread to errors.Is; entries are what a
// removal past the retry bound may delete (removeMarked).
type unreadError struct {
	entries []unreadEntry
	other   error
}

func (e *unreadError) Error() string {
	if e.other != nil {
		return e.other.Error() + "; " + errRevokeUnread.Error()
	}
	return errRevokeUnread.Error()
}

func (e *unreadError) Is(target error) bool { return target == errRevokeUnread }

func (e *unreadError) Unwrap() error { return e.other }

// listError is a removal that could not read the list of sessions filed
// under the subject (the store failed, or the list is under a key this
// process does not hold): it does not know which sessions there are.
type listError struct {
	err error
}

func (e *listError) Error() string { return e.err.Error() }

func (e *listError) Unwrap() error { return e.err }

// listed says whether a removal that answered err read every list it
// looked at.
func listed(err error) bool {
	var unlisted *listError
	return !errors.As(err, &unlisted)
}

// withUnread adds the sessions that could not be opened to problem.
func withUnread(problem error, unread []unreadEntry) error {
	if len(unread) == 0 {
		return problem
	}
	return mergeRevokeErr(problem, &unreadError{entries: unread})
}

// mergeRevokeErr is both removals' errors as one: every unread entry, and
// the first other error.
func mergeRevokeErr(a, b error) error {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	var entries []unreadEntry
	var other error
	for _, err := range []error{a, b} {
		var unread *unreadError
		if errors.As(err, &unread) {
			entries = append(entries, unread.entries...)
			if other == nil {
				other = unread.other
			}
		} else if other == nil {
			other = err
		}
	}
	if len(entries) == 0 {
		return other
	}
	return &unreadError{entries: entries, other: other}
}

// removeMarked deletes, over the version read, a slot that still holds the
// sign-in it held when a removal could not open it (the same marker); a
// newer sign-in there, or an entry with no marker, is kept.
func (c *sessionCache) removeMarked(entry unreadEntry) error {
	if entry.gen == "" || c.legacy != nil {
		return nil
	}
	for attempt := 0; attempt < 8; attempt++ {
		data, version, err := c.bytes.Get(entry.slot)
		if err != nil {
			return err
		}
		if data == nil || envelopeGen(data) != entry.gen {
			return nil
		}
		gone, err := c.swapSlot(entry.slot, version, nil)
		if err != nil || gone {
			// Its index entries are left: no key here opens it to find
			// them, and every removal checks a session before it acts.
			return err
		}
	}
	return errCode("session", "the session changed too often to remove")
}

// removeMarked is removeMarked for each entry; the first error is returned.
func (rp *RelyingParty) removeMarked(entries []unreadEntry) error {
	cache := rp.sessionCache()
	var first error
	for _, entry := range entries {
		if err := cache.removeMarked(entry); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// newGeneration is a fresh sign-in marker.
func newGeneration() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand does not fail on a supported platform; were it to,
		// the session has no marker and is never removed by one.
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// errRevokeUnread is a session filed under the subject that this process
// could not open (a key it does not hold, or a provider that failed): it is
// kept, and left in the index for a process that can.
var errRevokeUnread = errors.New("a session filed under the subject could not be read here and was kept")

// indexRemove deletes every session filed under input that still belongs
// to it, and takes them out of the index entry. Each session is opened and
// checked first: an index entry can be stale (the session it named was
// signed out, and its handle used again by someone else), and a stale entry
// must never remove another person's session.
func (c *sessionCache) indexRemove(input string, notAfter float64) (int, error) {
	if !c.indexed() {
		return 0, nil
	}
	slots, _, _, err := c.indexSlots(input)
	if err != nil {
		return 0, &listError{err: err}
	}
	if len(slots) == 0 {
		return 0, nil
	}
	removed := 0
	var problem error
	var unread []unreadEntry
	settled := map[string]bool{}
	for _, slot := range slots {
		for attempt := 0; attempt < 8; attempt++ {
			data, version, err := c.bytes.Get(slot)
			if err != nil {
				problem = err
				break
			}
			if data == nil {
				settled[slot] = true
				break
			}
			var login Login
			openErr := c.codec.open(sessionNamespace, slot, data, &login)
			if openErr == errCacheEntry {
				_, _ = c.swapSlot(slot, version, nil)
				settled[slot] = true
				break
			}
			if openErr != nil {
				unread = append(unread, unreadEntry{slot: slot, gen: envelopeGen(data)})
				break
			}
			if !containsString(indexInputs(&login), input) {
				// Stale: the slot now holds a session of someone else.
				settled[slot] = true
				break
			}
			if !createdBy(&login, notAfter) {
				// A sign-in after the event: not one it ends.
				break
			}
			gone, err := c.swapSlot(slot, version, nil)
			if err != nil {
				problem = err
				break
			}
			if gone {
				removed++
				settled[slot] = true
				if err := c.indexDrop(&login, slot, input); err != nil && problem == nil {
					problem = err
				}
				break
			}
			// Written meanwhile: read it again.
		}
	}
	if len(settled) > 0 {
		if err := c.indexUpdate(input, func(current []string) []string {
			kept := []string{}
			for _, slot := range current {
				if !settled[slot] {
					kept = append(kept, slot)
				}
			}
			return kept
		}); err != nil && problem == nil {
			problem = err
		}
		// A sign-in writes the index, then its session, then checks the
		// index still names it. One that saved and checked between this
		// revocation's read and its index write above has just been taken
		// out of the index: each slot taken out is read again, and put
		// back if it now holds a session of this subject.
		for slot := range settled {
			data, version, err := c.bytes.Get(slot)
			if err != nil || data == nil {
				continue
			}
			var login Login
			if c.codec.open(sessionNamespace, slot, data, &login) != nil || !containsString(indexInputs(&login), input) {
				continue
			}
			if createdBy(&login, notAfter) {
				// A sign-in the event covers: it goes, over the version
				// read, rather than back into the index.
				gone, err := c.dropSession(slot, version, &login)
				if err != nil && problem == nil {
					problem = err
				}
				if gone {
					removed++
					continue
				}
				if err != nil {
					continue
				}
				// Written meanwhile: filed again below, for the next
				// removal to look at.
			}
			if err := c.indexUpdate(input, func(current []string) []string {
				if containsString(current, slot) {
					return current
				}
				return append(current, slot)
			}); err != nil && problem == nil {
				problem = err
			}
		}
	}
	return removed, withUnread(problem, unread)
}

type sessionLock struct {
	mu   sync.Mutex
	refs int
}

// SetSessionStore replaces the session store. Call it before the first
// sign-in. A *MemorySessionStore (and nil, which makes one) is encrypted;
// any other SessionStore holds Login values in the clear, and the library
// logs that once.
func (rp *RelyingParty) SetSessionStore(store SessionStore) {
	if store == nil {
		store = NewMemorySessionStore()
	}
	var cache *sessionCache
	if memory, ok := store.(*MemorySessionStore); ok {
		cache = memory.cache
	} else {
		cache = newLegacyCache(store)
	}
	cache.setLifetimes(rp.lifetimes)
	rp.replaceCache(store, cache)
	rp.warnPlain(cache)
}

// SetCacheStore puts the session cache in an application's byte store,
// shared with the application's other processes. keys encrypts every
// entry; give every process the same keys. Without keys (nil) the entries
// are stored unencrypted and the library logs that once. Call it before the
// first sign-in. Moving to it from SetSessionStore, or changing the index
// key, changes every slot key: existing sessions sign in once again.
func (rp *RelyingParty) SetCacheStore(store CacheStore, keys CacheKeyProvider) {
	if store == nil {
		rp.SetSessionStore(nil)
		return
	}
	cache := newByteCache(store, keys)
	cache.setLifetimes(rp.lifetimes)
	rp.replaceCache(cacheSessionStore{cache: cache}, cache)
	rp.warnPlain(cache)
}

// replaceCache installs a store. A cache SetCacheStore made is this relying
// party's alone, so when it is replaced its eviction listener is removed
// from its store; a MemorySessionStore's is shared and stays.
func (rp *RelyingParty) replaceCache(store SessionStore, cache *sessionCache) {
	rp.mu.Lock()
	previous, own := rp.store.(cacheSessionStore)
	rp.store = store
	rp.cache = cache
	rp.mu.Unlock()
	if own && previous.cache != cache && previous.cache.unlisten != nil {
		previous.cache.unlisten()
	}
}

// SetLogger replaces where the relying party's warnings go (the default
// writes a line). Nothing it is given contains a token, secret or key.
func (rp *RelyingParty) SetLogger(log Logger) {
	if log == nil {
		log = stdLogger{}
	}
	rp.mu.Lock()
	rp.log = log
	rp.mu.Unlock()
}

func (rp *RelyingParty) logger() Logger {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	if rp.log == nil {
		return stdLogger{}
	}
	return rp.log
}

func (rp *RelyingParty) warnPlain(cache *sessionCache) {
	if cache.plain == "" {
		return
	}
	rp.mu.Lock()
	already := rp.warnedPlain
	rp.warnedPlain = true
	rp.mu.Unlock()
	if !already {
		rp.logger().Warn("oidc: " + cache.plain)
	}
}

// cacheSessionStore is SessionStore() over SetCacheStore's store.
type cacheSessionStore struct{ cache *sessionCache }

func (s cacheSessionStore) Get(id string) (*Login, error) {
	login, _, err := s.cache.load(id)
	return login, err
}

func (s cacheSessionStore) Set(id string, login *Login) error { return s.cache.save(id, login) }

func (s cacheSessionStore) Delete(id string) error { return s.cache.remove(id) }

// SessionStore is the store CompleteSession writes to. For the built-in
// stores its Get, Set and Delete take the application's session identifier;
// an application SessionStore is returned as given, keyed by slot.
func (rp *RelyingParty) SessionStore() SessionStore {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	return rp.store
}

func (rp *RelyingParty) sessionCache() *sessionCache {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	return rp.cache
}

// lifetimes are the idle timeout and absolute lifetime in seconds, 0 off.
func (rp *RelyingParty) lifetimes() (float64, float64) {
	idle := DefaultSessionIdleTimeoutSec
	absolute := DefaultSessionAbsoluteLifetimeSec
	if v, ok := asFloat(rp.config["sessionIdleTimeoutSec"]); ok {
		idle = v
	}
	if v, ok := asFloat(rp.config["sessionAbsoluteLifetimeSec"]); ok {
		absolute = v
	}
	return idle, absolute
}

// CompleteSession is Complete, and keeps the sign-in's tokens in the session
// store under sessionID. An empty sessionID makes a new handle. The handle is
// Login.Session either way.
func (rp *RelyingParty) CompleteSession(query map[string]string, txn *Transaction, sessionID string) (*Login, error) {
	login, err := rp.Complete(query, txn)
	if err != nil {
		return nil, err
	}
	if sessionID == "" {
		handle, err := RandomToken()
		if err != nil {
			return nil, errCause("session", err.Error(), err)
		}
		sessionID = handle
	}
	login.Session = sessionID
	now := nowSec()
	login.CreatedAt, login.LastUsedAt = now, now
	login.Generation = newGeneration()
	cache := rp.sessionCache()
	slot, err := cache.slot(sessionID)
	if err != nil {
		return nil, errCause("session", "the session store refused the sign-in: "+err.Error(), err)
	}
	// A handle used again replaces the session it held; that session's
	// index entries go, so they cannot later name this one.
	previous, _, _ := cache.loadSlot(slot)
	// The index first, then the session, then a check that the index still
	// names it: a revocation that ran in between finds the slot empty and
	// takes it out of the index, and the session would be one no event
	// could end. A session the index does not name fails the sign-in.
	filed := false
	for attempt := 0; attempt < 3 && !filed; attempt++ {
		if err := cache.indexAdd(login, slot); err != nil {
			return nil, rp.failSignIn(cache, slot, login, attempt > 0, "the session's revocation index could not be updated: "+err.Error(), err)
		}
		if attempt == 0 {
			if err := cache.save(sessionID, login); err != nil {
				return nil, rp.failSignIn(cache, slot, login, false, "the session store refused the sign-in: "+err.Error(), err)
			}
		}
		names, err := cache.indexNames(login, slot)
		if err != nil {
			return nil, rp.failSignIn(cache, slot, login, true, "the session's revocation index could not be read: "+err.Error(), err)
		}
		filed = names
	}
	if !filed {
		return nil, rp.failSignIn(cache, slot, login, true, "the session's revocation index kept changing", nil)
	}
	if previous != nil {
		if err := cache.indexDrop(previous, slot, indexInputs(login)...); err != nil {
			rp.logger().Warn("oidc: the replaced session's revocation index entries were not all removed: " + err.Error())
		}
	}
	cache.sweepIndex()
	return login, nil
}

// failSignIn undoes a sign-in that the index could not name: the session
// (when it was written) and the index entries are removed, and a failure
// of that undoing is logged and reported in the error, never ignored.
func (rp *RelyingParty) failSignIn(cache *sessionCache, slot string, login *Login, written bool, message string, cause error) error {
	var undo []string
	if written {
		if err := cache.removeSlot(slot); err != nil {
			undo = append(undo, "the session was not removed: "+err.Error())
		}
	}
	if err := cache.indexDrop(login, slot); err != nil {
		undo = append(undo, "its index entries were not removed: "+err.Error())
	}
	if len(undo) > 0 {
		message += "; undoing the sign-in failed: " + strings.Join(undo, "; ")
		rp.logger().Warn("oidc: a failed sign-in was not fully undone: " + strings.Join(undo, "; "))
	}
	if cause == nil {
		return errCode("session", message)
	}
	return errCause("session", message, cause)
}

// readSession is the read every caller goes through: an entry past its
// absolute lifetime, or idle for longer than the idle timeout, is deleted
// and is no session; LastUsedAt is written back at most once a minute, over
// the version read.
func (rp *RelyingParty) readSession(cache *sessionCache, sessionID string) (*Login, string, error) {
	login, version, err := cache.load(sessionID)
	if err != nil || login == nil {
		return nil, "", err
	}
	now := nowSec()
	idle, absolute := rp.lifetimes()
	// CreatedAt is the sign-in time and is never stamped at a read: an
	// entry written before it was recorded counts as created before any
	// event that revokes it. Its absolute lifetime counts from FirstSeenAt,
	// stamped at its first read here.
	began := lifetimeStart(login)
	if (absolute > 0 && began > 0 && now-began > absolute) || (idle > 0 && login.LastUsedAt > 0 && now-login.LastUsedAt > idle) {
		if slot, err := cache.slot(sessionID); err == nil {
			_, _ = cache.dropSession(slot, version, login)
		}
		return nil, "", nil
	}
	if (login.CreatedAt <= 0 && login.FirstSeenAt <= 0) || login.Generation == "" {
		if login.CreatedAt <= 0 && login.FirstSeenAt <= 0 {
			login.FirstSeenAt = now
		}
		if login.Generation == "" {
			login.Generation = newGeneration()
		}
		login.LastUsedAt = now
		_, _ = cache.swap(sessionID, version, login)
		return cache.load(sessionID)
	}
	if now-login.LastUsedAt >= lastUsedEvery {
		login.LastUsedAt = now
		// Whether this write or another process's won, read what is there.
		_, _ = cache.swap(sessionID, version, login)
		return cache.load(sessionID)
	}
	return login, version, nil
}

// SessionAccessToken returns a valid access token for a session: the cached
// one while it has more than 30 seconds left, otherwise one obtained with the
// refresh token (with a DPoP proof when DPoP is in use), and the cache is
// updated. A failed refresh removes the session and is refused.
//
// One refresh per session runs at a time in this process; callers that
// arrive meanwhile wait and get its result. The refreshed tokens are written
// only over the entry the refresh started from, so a session signed out or
// revoked meanwhile, by any process, stays gone. When the provider answers
// invalid_grant because another process already rotated the refresh token,
// the tokens that process wrote are used.
func (rp *RelyingParty) SessionAccessToken(sessionID string) (Access, error) {
	if sessionID == "" {
		return Access{}, errCode("session", "there is no session identifier")
	}
	unlock := rp.lockSession(sessionID)
	defer unlock()
	cache := rp.sessionCache()
	login, version, err := rp.readSession(cache, sessionID)
	if err != nil {
		return Access{}, errCause("session", "the session store could not be read: "+err.Error(), err)
	}
	if login == nil {
		return Access{}, errCode("session", "there is no such session")
	}
	for attempt := 0; ; attempt++ {
		if !login.HasExpires || login.ExpiresAt-nowSec() > SessionRefreshMargin {
			return accessOfLogin(login), nil
		}
		slot, err := cache.slot(sessionID)
		if err != nil {
			return Access{}, errCause("session", "the session store could not be read: "+err.Error(), err)
		}
		if login.RefreshToken == "" {
			_, _ = cache.dropSession(slot, version, login)
			return Access{}, errCode("session", "the session's access token has expired, and there is no refresh token")
		}
		spent := login.RefreshToken
		refreshed, err := rp.Refresh(spent, "", login)
		if err != nil {
			oe, isOAuth := err.(*OidcError)
			invalidGrant := isOAuth && oe.OAuthError == "invalid_grant"
			if invalidGrant && attempt == 0 {
				if current, currentVersion := rotatedElsewhere(cache, sessionID, spent); current != nil {
					// Another process rotated it first: use what it wrote.
					login, version = current, currentVersion
					continue
				}
			}
			refusal := errCause("session", "the session's refresh was refused: "+err.Error(), err)
			if isOAuth {
				refusal.OAuthError = oe.OAuthError
			}
			if invalidGrant {
				// The provider refused the refresh token itself, and no
				// other process holds a newer one: the session is over.
				_, _ = cache.dropSession(slot, version, login)
			}
			// Anything else (the network, a server error, a refusal that
			// is not about this grant) leaves the session as it was, for
			// the next call to try again.
			return Access{}, refusal
		}
		refreshed.Session = sessionID
		refreshed.CreatedAt = login.CreatedAt
		refreshed.FirstSeenAt = login.FirstSeenAt
		refreshed.Generation = login.Generation
		refreshed.LastUsedAt = nowSec()
		return rp.writeRefreshed(cache, sessionID, version, spent, refreshed)
	}
}

// rotatedElsewhere re-reads the store after invalid_grant, for the entry
// another process wrote with a new refresh token. That process may have its
// answer from the provider and not yet have written it, so the read is
// repeated over a fraction of a second (a retry delay inside one operation,
// not a timer) before the token still stored is taken to be refused.
func rotatedElsewhere(cache *sessionCache, sessionID, spent string) (*Login, string) {
	for _, pause := range rotationRereads {
		time.Sleep(pause)
		current, version, err := cache.load(sessionID)
		if err != nil || current == nil {
			return nil, ""
		}
		if current.RefreshToken != spent {
			return current, version
		}
	}
	return nil, ""
}

var rotationRereads = []time.Duration{0, 25 * time.Millisecond, 75 * time.Millisecond, 150 * time.Millisecond}

// writeRefreshed writes refreshed over the version read. If the entry moved
// meanwhile: gone stays gone; a last-use write by another process is
// written over; a rotation by another process is kept, and the caller still
// gets this refresh's valid access token.
func (rp *RelyingParty) writeRefreshed(cache *sessionCache, sessionID, version, spent string, refreshed *Login) (Access, error) {
	for attempt := 0; attempt < 8; attempt++ {
		wrote, err := cache.swap(sessionID, version, refreshed)
		if err != nil {
			return Access{}, errCause("session", "the session store refused the refreshed tokens: "+err.Error(), err)
		}
		if wrote {
			return accessOfLogin(refreshed), nil
		}
		current, currentVersion, err := cache.load(sessionID)
		if err != nil {
			return Access{}, errCause("session", "the session store could not be read: "+err.Error(), err)
		}
		if current == nil {
			return Access{}, errCode("session", "the session was removed while its tokens were refreshed")
		}
		if current.RefreshToken != spent {
			return accessOfLogin(refreshed), nil
		}
		version = currentVersion
	}
	return Access{}, errCode("session", "the session changed too often to write its refreshed tokens")
}

// Session is the sign-in a session holds, or nil. It is a read: an expired
// entry is removed.
func (rp *RelyingParty) Session(sessionID string) (*Login, error) {
	login, _, err := rp.readSession(rp.sessionCache(), sessionID)
	if err != nil {
		return nil, errCause("session", "the session store could not be read: "+err.Error(), err)
	}
	return login, nil
}

// removeSessionCreatedBy is RemoveSession for a session created at or
// before notAfter only (0: whenever it was created).
func (rp *RelyingParty) removeSessionCreatedBy(sessionID string, notAfter float64) error {
	if notAfter <= 0 {
		return rp.RemoveSession(sessionID)
	}
	if sessionID == "" {
		return nil
	}
	unlock := rp.lockSession(sessionID)
	defer unlock()
	if err := rp.sessionCache().removeCreatedBy(sessionID, notAfter); err != nil {
		return errCause("session", "the session store could not remove the session: "+err.Error(), err)
	}
	return nil
}

// RemoveSession clears a session's tokens: sign-out, or a CAEP session-revoked.
// It takes the session's lock, so a refresh already in flight finishes first
// and cannot write the session back afterwards.
func (rp *RelyingParty) RemoveSession(sessionID string) error {
	if sessionID == "" {
		return nil
	}
	unlock := rp.lockSession(sessionID)
	defer unlock()
	if err := rp.sessionCache().remove(sessionID); err != nil {
		return errCause("session", "the session store could not remove the session: "+err.Error(), err)
	}
	return nil
}

// RevokeCachedSessions removes, from the session store, the sessions a
// Shared Signals subject names: those of the provider session sid when it
// is given (falling back, unless onlySession, to the subject's when none is
// filed under it), else every session of the subject sub, else of the
// address email. Given only sid and not onlySession, it removes every
// session of each person who owns a session filed under sid, then what is
// left under sid. It answers how many it removed. The receiver calls it once
// it is given this relying party; an application may too. With an
// application SessionStore, which keeps no index, it removes nothing.
func (rp *RelyingParty) RevokeCachedSessions(sid, sub, email string, onlySession bool) (int, error) {
	return rp.revokeCreatedBy(sid, sub, email, onlySession, 0)
}

// revokeCreatedBy is RevokeCachedSessions for sessions created at or
// before notAfter only (0: every one).
func (rp *RelyingParty) revokeCreatedBy(sid, sub, email string, onlySession bool, notAfter float64) (int, error) {
	cache := rp.sessionCache()
	if !cache.indexed() {
		return 0, nil
	}
	if sid != "" && !onlySession && sub == "" && email == "" {
		return cache.revokeOwnersOf(sid, notAfter)
	}
	if sid != "" {
		removed, err := cache.indexRemove("sid\x00"+sid, notAfter)
		if err != nil || removed > 0 || onlySession {
			return removed, err
		}
	}
	if sub != "" {
		return cache.indexRemove("sub\x00"+sub, notAfter)
	}
	if email != "" {
		return cache.indexRemove("email\x00"+strings.ToLower(email), notAfter)
	}
	return 0, nil
}

// lockSession serialises refreshes and removal of one session in this
// process, so a rotated refresh token is not spent twice and a removed
// session is not written back by a refresh.
func (rp *RelyingParty) lockSession(sessionID string) func() {
	rp.mu.Lock()
	lock := rp.sessionLocks[sessionID]
	if lock == nil {
		lock = &sessionLock{}
		rp.sessionLocks[sessionID] = lock
	}
	lock.refs++
	rp.mu.Unlock()
	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		rp.mu.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(rp.sessionLocks, sessionID)
		}
		rp.mu.Unlock()
	}
}

func accessOfLogin(login *Login) Access {
	return Access{
		AccessToken: login.AccessToken,
		TokenType:   login.TokenType,
		ExpiresAt:   login.ExpiresAt,
		HasExpires:  login.HasExpires,
		Scope:       login.Scope,
	}
}

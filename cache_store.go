// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"container/heap"
	"strconv"
	"strings"
	"sync"
)

// CacheStore is the byte-level store behind the session cache: what an
// application implements over Redis, SQL or anything else several processes
// share. Slots are opaque strings the library makes (a namespace and an
// HMAC of the identifier, never the identifier); values are opaque bytes
// (an AES-256-GCM envelope when a CacheKeyProvider is set). Get answers a
// nil value for a slot it does not hold, and a version that changes every
// time the slot is written ("" is fine for a store that has none).
//
// A store that can also implement CompareAndSetter should: the library then
// writes refreshed tokens, last-use times and index updates only over the
// version it read. Without it the library reads, checks and writes under
// one lock in this process, which another process can interleave with.
//
// Two kinds of slot share the store: sessions ("oidc-session/...") and the
// revocation index ("oidc-index/..."), which names the sessions of a
// subject, provider session and address. A store that bounds itself should
// bound sessions only, and never drop an index slot while a session it
// names is held, or that session can no longer be revoked by a Shared
// Signals event.
type CacheStore interface {
	Get(slot string) (value []byte, version string, err error)
	Set(slot string, value []byte) error
	Delete(slot string) error
}

// CompareAndSetter writes next only when the slot is still at expected
// ("" meaning absent). next nil deletes. It reports whether it wrote.
//
// The versions are the whole of the guarantee, so they must be:
//   - non-empty whenever the slot is held ("" means absent and nothing
//     else), and
//   - never reused for a slot, not even after the slot is deleted and
//     written again. A per-slot counter that starts again at 1 when the slot
//     is re-created gives ABA: a write over a version read before a
//     sign-out and a new sign-in would land on the new session. Use a
//     random value per write, or a counter that outlives the slot (a
//     store-wide sequence, a database row version that is never reset).
type CompareAndSetter interface {
	CompareAndSet(slot, expectedVersion string, next []byte) (bool, error)
}

// DefaultMaxCacheEntries bounds a MemoryCacheStore built with 0: the
// number of sessions it holds. Index slots are not counted.
const DefaultMaxCacheEntries = 100000

// indexBackstop is how many index slots, per session the bound allows, a
// MemoryCacheStore holds before the relying party sweeps out the index
// slots whose sessions are all gone. A live session is filed under at most
// three, so past four there are orphans to find.
const indexBackstop = 4

// MemoryCacheStore is a CacheStore and CompareAndSetter in this process's
// memory. It is bounded at the insert by the number of sessions it holds:
// at the bound an expired session goes first, then the oldest, and the
// index entries that name it go with it. Index slots are neither counted
// nor evicted; each goes when the last session it names goes. Two relying
// parties given the same MemoryCacheStore behave as two processes sharing
// one backing store.
type MemoryCacheStore struct {
	mu      sync.Mutex
	max     int
	seq     uint64
	entries map[string]memoryCacheEntry
	// counted is the number of entries that are sessions; indexes the
	// number that are index slots.
	counted int
	indexes int
	// order is the insertion order of sessions, as (slot, version at
	// insert). A delete leaves its pair behind, skipped at eviction because
	// the version no longer matches, so a delete is O(1); order is
	// compacted when stale pairs reach the bound.
	order []memoryCacheSlot
	// expiries is a min-heap of when sessions expire, as the relying party
	// noted them: plaintext metadata, no identifier and nothing decrypted.
	// A pair whose slot was written again is skipped; the heap is compacted
	// when it passes twice the bound.
	expiries expiryHeap
	// listeners are told of each session the bound evicts, after the
	// store's lock is released, so the relying party can take it out of
	// the index.
	listeners  map[uint64]func(slot string, value []byte)
	listenerID uint64
}

type memoryCacheSlot struct {
	slot    string
	version uint64
}

type memoryCacheEntry struct {
	value []byte
	// version changes on every write; inserted is the version the slot was
	// first written at, which its pair in order carries.
	version  uint64
	inserted uint64
	// expires is when the session expires (Unix seconds), 0 not noted.
	expires float64
}

type memoryEviction struct {
	slot  string
	value []byte
}

type expiryPair struct {
	at      float64
	slot    string
	version uint64
}

type expiryHeap []expiryPair

func (h expiryHeap) Len() int { return len(h) }

func (h expiryHeap) Less(i, j int) bool { return h[i].at < h[j].at }

func (h expiryHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h *expiryHeap) Push(x any) { *h = append(*h, x.(expiryPair)) }

func (h *expiryHeap) Pop() any {
	old := *h
	last := old[len(old)-1]
	*h = old[:len(old)-1]
	return last
}

// NewMemoryCacheStore holds at most maxEntries sessions (0: the default).
func NewMemoryCacheStore(maxEntries int) *MemoryCacheStore {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxCacheEntries
	}
	return &MemoryCacheStore{max: maxEntries, entries: map[string]memoryCacheEntry{}, listeners: map[uint64]func(string, []byte){}}
}

// isIndexSlot is a revocation index slot, which the bound does not count.
func isIndexSlot(slot string) bool {
	return strings.HasPrefix(slot, indexNamespace+"/")
}

// onEvict adds a listener and answers the function that removes it.
func (m *MemoryCacheStore) onEvict(fn func(slot string, value []byte)) func() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listenerID++
	id := m.listenerID
	m.listeners[id] = fn
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.listeners, id)
	}
}

func (m *MemoryCacheStore) listenersLocked() []func(string, []byte) {
	out := make([]func(string, []byte), 0, len(m.listeners))
	for _, fn := range m.listeners {
		out = append(out, fn)
	}
	return out
}

// tell runs the eviction listeners outside the lock, then wipes the copies.
func (m *MemoryCacheStore) tell(gone []memoryEviction, listeners []func(string, []byte)) {
	for _, one := range gone {
		for _, fn := range listeners {
			fn(one.slot, one.value)
		}
		wipe(one.value)
	}
}

// noteExpiry records when the session in slot expires, so the bound takes
// it before a live one. It applies to the slot as it is now written.
func (m *MemoryCacheStore) noteExpiry(slot string, at float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.entries[slot]
	if !ok || isIndexSlot(slot) || at <= 0 {
		return
	}
	entry.expires = at
	m.entries[slot] = entry
	heap.Push(&m.expiries, expiryPair{at: at, slot: slot, version: entry.version})
	if len(m.expiries) > 2*m.max {
		kept := m.expiries[:0]
		for _, pair := range m.expiries {
			if held, ok := m.entries[pair.slot]; ok && held.version == pair.version && held.expires == pair.at {
				kept = append(kept, pair)
			}
		}
		m.expiries = kept
		heap.Init(&m.expiries)
	}
}

// indexOverBackstop says whether index slots have passed the backstop.
func (m *MemoryCacheStore) indexOverBackstop() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.indexes > indexBackstop*m.max
}

// indexSlotList is every index slot held.
func (m *MemoryCacheStore) indexSlotList() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, m.indexes)
	for slot := range m.entries {
		if isIndexSlot(slot) {
			out = append(out, slot)
		}
	}
	return out
}

func (m *MemoryCacheStore) Get(slot string) ([]byte, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.entries[slot]
	if !ok {
		return nil, "", nil
	}
	return append([]byte(nil), entry.value...), strconv.FormatUint(entry.version, 10), nil
}

func (m *MemoryCacheStore) Set(slot string, value []byte) error {
	m.mu.Lock()
	gone := m.put(slot, value)
	listeners := m.listenersLocked()
	m.mu.Unlock()
	m.tell(gone, listeners)
	return nil
}

func (m *MemoryCacheStore) Delete(slot string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.remove(slot)
	return nil
}

func (m *MemoryCacheStore) CompareAndSet(slot, expected string, next []byte) (bool, error) {
	m.mu.Lock()
	entry, ok := m.entries[slot]
	current := ""
	if ok {
		current = strconv.FormatUint(entry.version, 10)
	}
	if current != expected {
		m.mu.Unlock()
		return false, nil
	}
	var gone []memoryEviction
	if next == nil {
		m.remove(slot)
	} else {
		gone = m.put(slot, next)
	}
	listeners := m.listenersLocked()
	m.mu.Unlock()
	m.tell(gone, listeners)
	return true, nil
}

// Len is the number of slots held, index slots included.
func (m *MemoryCacheStore) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}

func (m *MemoryCacheStore) evictLocked(slot string, held memoryCacheEntry, gone []memoryEviction) []memoryEviction {
	gone = append(gone, memoryEviction{slot: slot, value: held.value})
	delete(m.entries, slot)
	m.counted--
	return gone
}

func (m *MemoryCacheStore) put(slot string, value []byte) []memoryEviction {
	m.seq++
	if old, exists := m.entries[slot]; exists {
		wipe(old.value)
		m.entries[slot] = memoryCacheEntry{value: append([]byte(nil), value...), version: m.seq, inserted: old.inserted}
		return nil
	}
	if isIndexSlot(slot) {
		m.entries[slot] = memoryCacheEntry{value: append([]byte(nil), value...), version: m.seq, inserted: m.seq}
		m.indexes++
		return nil
	}
	var gone []memoryEviction
	if m.counted >= m.max {
		// Expired sessions first, from the plaintext expiry heap.
		now := nowSec()
		for m.counted >= m.max && len(m.expiries) > 0 && m.expiries[0].at <= now {
			pair := heap.Pop(&m.expiries).(expiryPair)
			if held, ok := m.entries[pair.slot]; ok && held.version == pair.version && held.expires == pair.at {
				gone = m.evictLocked(pair.slot, held, gone)
			}
		}
	}
	for m.counted >= m.max && len(m.order) > 0 {
		oldest := m.order[0]
		m.order = m.order[1:]
		if held, ok := m.entries[oldest.slot]; ok && held.inserted == oldest.version {
			gone = m.evictLocked(oldest.slot, held, gone)
		}
	}
	if len(m.order) >= 2*m.max {
		kept := make([]memoryCacheSlot, 0, m.counted+1)
		for _, pair := range m.order {
			if held, ok := m.entries[pair.slot]; ok && held.inserted == pair.version {
				kept = append(kept, pair)
			}
		}
		m.order = kept
	}
	m.entries[slot] = memoryCacheEntry{value: append([]byte(nil), value...), version: m.seq, inserted: m.seq}
	m.counted++
	m.order = append(m.order, memoryCacheSlot{slot: slot, version: m.seq})
	return gone
}

func (m *MemoryCacheStore) remove(slot string) {
	if entry, ok := m.entries[slot]; ok {
		wipe(entry.value)
		delete(m.entries, slot)
		if isIndexSlot(slot) {
			m.indexes--
		} else {
			m.counted--
		}
	}
}

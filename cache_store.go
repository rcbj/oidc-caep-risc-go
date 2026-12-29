// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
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

// MemoryCacheStore is a CacheStore and CompareAndSetter in this process's
// memory. It is bounded at the insert by the number of sessions it holds:
// at the bound the oldest session goes first, and the index entries that
// name it go with it. Index slots are neither counted nor evicted; each
// goes when the last session it names goes. Two relying parties given the
// same MemoryCacheStore behave as two processes sharing one backing store.
type MemoryCacheStore struct {
	mu      sync.Mutex
	max     int
	seq     uint64
	entries map[string]memoryCacheEntry
	// counted is the number of entries that are sessions, not index slots.
	counted int
	// order is the insertion order of sessions, as (slot, version at
	// insert). A delete leaves its pair behind, skipped at eviction because
	// the version no longer matches, so a delete is O(1); order is
	// compacted when stale pairs reach the bound.
	order []memoryCacheSlot
	// evicted is told of each session the bound evicts, after the store's
	// lock is released, so the relying party can take it out of the index.
	evicted []func(slot string, value []byte)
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
}

type memoryEviction struct {
	slot  string
	value []byte
}

// NewMemoryCacheStore holds at most maxEntries sessions (0: the default).
func NewMemoryCacheStore(maxEntries int) *MemoryCacheStore {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxCacheEntries
	}
	return &MemoryCacheStore{max: maxEntries, entries: map[string]memoryCacheEntry{}}
}

// isIndexSlot is a revocation index slot, which the bound does not count.
func isIndexSlot(slot string) bool {
	return strings.HasPrefix(slot, indexNamespace+"/")
}

func (m *MemoryCacheStore) onEvict(fn func(slot string, value []byte)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.evicted = append(m.evicted, fn)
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
	listeners := m.evicted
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
	listeners := m.evicted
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

func (m *MemoryCacheStore) put(slot string, value []byte) []memoryEviction {
	m.seq++
	if old, exists := m.entries[slot]; exists {
		wipe(old.value)
		m.entries[slot] = memoryCacheEntry{value: append([]byte(nil), value...), version: m.seq, inserted: old.inserted}
		return nil
	}
	if isIndexSlot(slot) {
		m.entries[slot] = memoryCacheEntry{value: append([]byte(nil), value...), version: m.seq, inserted: m.seq}
		return nil
	}
	var gone []memoryEviction
	for m.counted >= m.max && len(m.order) > 0 {
		oldest := m.order[0]
		m.order = m.order[1:]
		if held, ok := m.entries[oldest.slot]; ok && held.inserted == oldest.version {
			gone = append(gone, memoryEviction{slot: oldest.slot, value: held.value})
			delete(m.entries, oldest.slot)
			m.counted--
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
		if !isIndexSlot(slot) {
			m.counted--
		}
	}
}

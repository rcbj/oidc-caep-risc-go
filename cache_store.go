// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"strconv"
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
// version it read. Without it the library reads, checks and writes, which
// another process can interleave with.
type CacheStore interface {
	Get(slot string) (value []byte, version string, err error)
	Set(slot string, value []byte) error
	Delete(slot string) error
}

// CompareAndSetter writes next only when the slot is still at expected
// ("" meaning absent). next nil deletes. It reports whether it wrote.
type CompareAndSetter interface {
	CompareAndSet(slot, expectedVersion string, next []byte) (bool, error)
}

// DefaultMaxCacheEntries bounds a MemoryCacheStore built with 0.
const DefaultMaxCacheEntries = 100000

// MemoryCacheStore is a CacheStore and CompareAndSetter in this process's
// memory, bounded at the insert: the oldest slot goes first. Two relying
// parties given the same MemoryCacheStore behave as two processes sharing
// one backing store.
type MemoryCacheStore struct {
	mu      sync.Mutex
	max     int
	seq     uint64
	entries map[string]memoryCacheEntry
	// order is insertion order, as (slot, version at insert). A delete
	// leaves its pair behind, skipped at eviction because the version no
	// longer matches, so a delete is O(1); order is compacted when stale
	// pairs reach the bound.
	order []memoryCacheSlot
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

// NewMemoryCacheStore holds at most maxEntries slots (0: the default).
func NewMemoryCacheStore(maxEntries int) *MemoryCacheStore {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxCacheEntries
	}
	return &MemoryCacheStore{max: maxEntries, entries: map[string]memoryCacheEntry{}}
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
	defer m.mu.Unlock()
	m.put(slot, value)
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
	defer m.mu.Unlock()
	entry, ok := m.entries[slot]
	current := ""
	if ok {
		current = strconv.FormatUint(entry.version, 10)
	}
	if current != expected {
		return false, nil
	}
	if next == nil {
		m.remove(slot)
	} else {
		m.put(slot, next)
	}
	return true, nil
}

// Len is the number of slots held, index slots included.
func (m *MemoryCacheStore) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}

func (m *MemoryCacheStore) put(slot string, value []byte) {
	m.seq++
	if old, exists := m.entries[slot]; exists {
		wipe(old.value)
		m.entries[slot] = memoryCacheEntry{value: append([]byte(nil), value...), version: m.seq, inserted: old.inserted}
		return
	}
	for len(m.entries) >= m.max && len(m.order) > 0 {
		oldest := m.order[0]
		m.order = m.order[1:]
		if held, ok := m.entries[oldest.slot]; ok && held.inserted == oldest.version {
			wipe(held.value)
			delete(m.entries, oldest.slot)
		}
	}
	if len(m.order) >= 2*m.max {
		kept := make([]memoryCacheSlot, 0, len(m.entries)+1)
		for _, pair := range m.order {
			if held, ok := m.entries[pair.slot]; ok && held.inserted == pair.version {
				kept = append(kept, pair)
			}
		}
		m.order = kept
	}
	m.entries[slot] = memoryCacheEntry{value: append([]byte(nil), value...), version: m.seq, inserted: m.seq}
	m.order = append(m.order, memoryCacheSlot{slot: slot, version: m.seq})
}

func (m *MemoryCacheStore) remove(slot string) {
	if entry, ok := m.entries[slot]; ok {
		wipe(entry.value)
		delete(m.entries, slot)
	}
}

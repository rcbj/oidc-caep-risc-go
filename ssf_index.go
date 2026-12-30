// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// sessionIndexNamespace keys the receiver's SessionIndex.
const sessionIndexNamespace = "oidc-ssf-session"

// SessionIndex is one process's memory of local sessions, bounded: expired
// sessions go first, then the oldest. It is held sealed: each session is
// AES-256-GCM under a random key made with the index and held only in its
// memory, and the table and its lookups (by local id, person, address and
// provider session) are keyed by an HMAC-SHA-256 under a second random key,
// never by the identifier. A session comes back as its JSON form: strings
// as they were, numbers as float64, and expires_at as Unix seconds.
type SessionIndex struct {
	mu       sync.Mutex
	max      int
	codec    cacheCodec
	order    []string
	sessions map[string]*sessionIndexEntry
	lookups  map[string]map[string]struct{}
}

type sessionIndexEntry struct {
	box        []byte
	expires    float64
	hasExpires bool
	// The lookup keys it is filed under, so removing it needs no opening.
	keys []string
}

func NewSessionIndex(maxSessions int) *SessionIndex {
	if maxSessions <= 0 {
		maxSessions = 100000
	}
	keys, err := NewRandomCacheKeyProvider()
	if err != nil {
		// crypto/rand does not fail on any platform Go supports.
		panic("oidc: no random session index key: " + err.Error())
	}
	return &SessionIndex{max: maxSessions, codec: cacheCodec{keys: keys}, sessions: map[string]*sessionIndexEntry{}, lookups: map[string]map[string]struct{}{}}
}

func (s *SessionIndex) String() string { return "oidc.SessionIndex{[redacted]}" }

func (s *SessionIndex) GoString() string { return s.String() }

func (s *SessionIndex) Format(f fmt.State, _ rune) { writeRedacted(f, s.String()) }

func (s *SessionIndex) key(kind, value string) string {
	if value == "" {
		return ""
	}
	slot, err := s.codec.slot(sessionIndexNamespace, kind+"\x00"+value)
	if err != nil {
		return ""
	}
	return slot
}

func (s *SessionIndex) open(slot string) map[string]any {
	entry := s.sessions[slot]
	if entry == nil {
		return nil
	}
	var session map[string]any
	if s.codec.open(sessionIndexNamespace, slot, entry.box, &session) != nil {
		return nil
	}
	return session
}

func (s *SessionIndex) expired(entry *sessionIndexEntry, now float64) bool {
	return entry.hasExpires && entry.expires <= now
}

func (s *SessionIndex) Add(session map[string]any) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	localID := sprint(session["local_id"])
	slot := s.key("l", localID)
	if slot == "" {
		return nil
	}
	previous := s.open(slot)
	if len(s.sessions) >= s.max && s.sessions[slot] == nil {
		now := nowSec()
		gone := map[string]bool{}
		for _, key := range s.order {
			if entry := s.sessions[key]; entry != nil && s.expired(entry, now) {
				gone[key] = true
			}
		}
		// Then the oldest, until there is room: one pass over the order.
		for _, key := range s.order {
			if len(s.sessions)-len(gone) < s.max {
				break
			}
			gone[key] = true
		}
		s.dropAll(gone)
	}
	stored := map[string]any{}
	for k, v := range session {
		stored[k] = v
	}
	if email, ok := stored["email"].(string); ok && email != "" {
		stored["email"] = strings.ToLower(email)
	}
	entry := &sessionIndexEntry{}
	if exp, ok := stamp(stored["expires_at"]); ok {
		stored["expires_at"] = exp
		entry.expires, entry.hasExpires = exp, true
	}
	box, err := s.codec.seal(sessionIndexNamespace, slot, stored)
	if err != nil {
		return previous
	}
	entry.box = box
	for _, key := range []string{
		s.key("p", sprint(stored["person"])),
		s.key("e", stringOf(stored["email"])),
		s.key("i", stringOf(stored["idp_session"])),
	} {
		if key != "" {
			entry.keys = append(entry.keys, key)
		}
	}
	if old := s.sessions[slot]; old != nil {
		s.unfile(old, slot)
	} else {
		s.order = append(s.order, slot)
	}
	s.sessions[slot] = entry
	for _, key := range entry.keys {
		set := s.lookups[key]
		if set == nil {
			set = map[string]struct{}{}
			s.lookups[key] = set
		}
		set[slot] = struct{}{}
	}
	return previous
}

func stringOf(value any) string {
	text, _ := value.(string)
	return text
}

func (s *SessionIndex) unfile(entry *sessionIndexEntry, slot string) {
	for _, key := range entry.keys {
		if set := s.lookups[key]; set != nil {
			delete(set, slot)
			if len(set) == 0 {
				delete(s.lookups, key)
			}
		}
	}
}

// drop removes a slot from the table, its lookups and the order.
func (s *SessionIndex) drop(slot string) {
	s.dropAll(map[string]bool{slot: true})
}

// dropAll removes slots from the table and their lookups, and compacts the
// order in a single pass.
func (s *SessionIndex) dropAll(gone map[string]bool) {
	if len(gone) == 0 {
		return
	}
	for slot := range gone {
		if entry := s.sessions[slot]; entry != nil {
			s.unfile(entry, slot)
			delete(s.sessions, slot)
		}
	}
	kept := s.order[:0]
	for _, key := range s.order {
		if !gone[key] {
			kept = append(kept, key)
		}
	}
	s.order = kept
}

func (s *SessionIndex) Remove(localID string) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	slot := s.key("l", localID)
	popped := s.open(slot)
	if s.sessions[slot] == nil {
		return nil
	}
	s.drop(slot)
	return popped
}

// Live lists the sessions still in force, oldest first.
func (s *SessionIndex) Live() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowSec()
	var out []map[string]any
	gone := map[string]bool{}
	for _, slot := range s.order {
		entry := s.sessions[slot]
		if entry == nil {
			continue
		}
		if s.expired(entry, now) {
			gone[slot] = true
			continue
		}
		if session := s.open(slot); session != nil {
			out = append(out, session)
		}
	}
	s.dropAll(gone)
	return out
}

// find opens only the sessions filed under one lookup key, oldest first.
func (s *SessionIndex) find(key string) []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	if key == "" || len(s.lookups[key]) == 0 {
		return nil
	}
	now := nowSec()
	var out []map[string]any
	gone := map[string]bool{}
	for _, slot := range s.order {
		if _, filed := s.lookups[key][slot]; !filed {
			continue
		}
		entry := s.sessions[slot]
		if s.expired(entry, now) {
			gone[slot] = true
			continue
		}
		if session := s.open(slot); session != nil {
			out = append(out, session)
		}
	}
	s.dropAll(gone)
	return out
}

func localIDsOf(sessions []map[string]any) []string {
	var out []string
	for _, session := range sessions {
		out = append(out, sprint(session["local_id"]))
	}
	return out
}

func (s *SessionIndex) ByPerson(person string) []string {
	return localIDsOf(s.find(s.key("p", person)))
}

func (s *SessionIndex) ByEmail(email string) []string {
	return localIDsOf(s.find(s.key("e", strings.ToLower(email))))
}

func (s *SessionIndex) ByIDPSession(idpSession string) []string {
	return localIDsOf(s.find(s.key("i", idpSession)))
}

// sessionsNaming are the live sessions filed under a person or an address.
func (s *SessionIndex) sessionsNaming(person, email string) []map[string]any {
	if person != "" {
		return s.find(s.key("p", person))
	}
	return s.find(s.key("e", strings.ToLower(email)))
}

func stamp(value any) (float64, bool) {
	if value == nil {
		return 0, false
	}
	if t, ok := value.(time.Time); ok {
		return float64(t.UnixNano()) / 1e9, true
	}
	return asFloat(value)
}

// TrackedFromLogin is what an OpenID Connect sign-in says about the session, for the index.
func TrackedFromLogin(localID string, login *Login, expiresAt *float64) map[string]any {
	session := map[string]any{"local_id": localID, "person": ""}
	if login != nil {
		session["person"] = login.Subject
		if email := verifiedEmail(login); email != "" {
			session["email"] = email
		}
		if login.SID != "" {
			session["idp_session"] = login.SID
		}
	}
	if expiresAt != nil {
		session["expires_at"] = *expiresAt
	}
	return session
}

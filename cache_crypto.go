// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
)

// cacheAADLabel opens the additional authenticated data of every cache
// entry, so an envelope made for anything else never opens here.
const cacheAADLabel = "iya-token-cache/v1"

// CacheKeyProvider supplies the keys that encrypt session cache entries
// (AES-256-GCM) and the key that hashes their slot keys (HMAC-SHA-256).
//
// Current is the key new entries are written with, and its id. ByID is the
// key an entry names; it answers nil and no error for an id it does not know
// (an entry under a retired key then reads as no session). IndexKey must not
// change while the store holds entries: a new one makes every slot key new,
// so every session signs in once again.
//
// The built-in memory store needs none: it makes a random key of its own.
// An application store (Redis, SQL) is encrypted only once the application
// supplies one, through SetCacheStore: NewStaticCacheKeyProvider for keys
// from its configuration, or its own implementation calling a KMS.
type CacheKeyProvider interface {
	Current() (kid string, key []byte, err error)
	ByID(kid string) ([]byte, error)
	IndexKey() ([]byte, error)
}

// RandomCacheKeyProvider holds one random 32-byte encryption key and one
// random index key, made when it is built and held only in this process's
// memory. Nothing exports or prints them. It is what the memory store uses.
type RandomCacheKeyProvider struct {
	mu    sync.RWMutex
	kid   string
	key   []byte
	index []byte
}

// NewRandomCacheKeyProvider makes a provider whose keys exist only in memory.
func NewRandomCacheKeyProvider() (*RandomCacheKeyProvider, error) {
	key := make([]byte, 32)
	index := make([]byte, 32)
	id := make([]byte, 9)
	for _, buf := range [][]byte{key, index, id} {
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
	}
	return &RandomCacheKeyProvider{
		kid:   "mem-" + base64.RawURLEncoding.EncodeToString(id),
		key:   key,
		index: index,
	}, nil
}

func (p *RandomCacheKeyProvider) Current() (string, []byte, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.key == nil {
		return "", nil, errors.New("the cache key was destroyed")
	}
	return p.kid, p.key, nil
}

func (p *RandomCacheKeyProvider) ByID(kid string) ([]byte, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if kid != p.kid || p.key == nil {
		return nil, nil
	}
	return p.key, nil
}

func (p *RandomCacheKeyProvider) IndexKey() ([]byte, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.index == nil {
		return nil, errors.New("the cache key was destroyed")
	}
	return p.index, nil
}

// Destroy overwrites the keys. Every entry they wrote reads as no session
// afterwards. Go cannot promise no copy is left elsewhere in memory; this
// is the best effort the language allows.
func (p *RandomCacheKeyProvider) Destroy() {
	p.mu.Lock()
	defer p.mu.Unlock()
	wipe(p.key)
	wipe(p.index)
	p.key, p.index = nil, nil
}

func (p *RandomCacheKeyProvider) String() string { return "RandomCacheKeyProvider{[redacted]}" }

func (p *RandomCacheKeyProvider) GoString() string { return p.String() }
func (p *RandomCacheKeyProvider) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(p.String()))
}

// StaticCacheKeyProvider serves keys an application holds, for a store
// several processes share: every process is given the same keys. Rotation
// is a new entry in keys and a new current id; the old key stays until the
// entries it wrote have expired (the absolute lifetime).
type StaticCacheKeyProvider struct {
	current string
	keys    map[string][]byte
	index   []byte
}

// NewStaticCacheKeyProvider takes 32-byte AES-256 keys by id, the id new
// entries are written under, and an index key of at least 32 bytes.
func NewStaticCacheKeyProvider(keys map[string][]byte, current string, indexKey []byte) (*StaticCacheKeyProvider, error) {
	if len(keys[current]) != 32 {
		return nil, errCode("config", "the current cache key must be 32 bytes (AES-256)")
	}
	held := make(map[string][]byte, len(keys))
	for kid, key := range keys {
		if kid == "" || len(key) != 32 {
			return nil, errCode("config", "every cache key needs an id and 32 bytes (AES-256)")
		}
		held[kid] = append([]byte(nil), key...)
	}
	if len(indexKey) < 32 {
		return nil, errCode("config", "the cache index key must be at least 32 bytes")
	}
	return &StaticCacheKeyProvider{current: current, keys: held, index: append([]byte(nil), indexKey...)}, nil
}

func (p *StaticCacheKeyProvider) Current() (string, []byte, error) {
	return p.current, p.keys[p.current], nil
}

func (p *StaticCacheKeyProvider) ByID(kid string) ([]byte, error) { return p.keys[kid], nil }

func (p *StaticCacheKeyProvider) IndexKey() ([]byte, error) { return p.index, nil }

func (p *StaticCacheKeyProvider) String() string { return "StaticCacheKeyProvider{[redacted]}" }

func (p *StaticCacheKeyProvider) GoString() string { return p.String() }
func (p *StaticCacheKeyProvider) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(p.String()))
}

// cacheEnvelope is what a store holds for one entry when a key is set.
type cacheEnvelope struct {
	V     int    `json:"v"`
	Kid   string `json:"kid"`
	Nonce string `json:"nonce"`
	CT    string `json:"ct"`
	// Gen is a session's sign-in marker (Login.Generation), in the clear
	// and bound into the additional data: it says which sign-in the entry
	// is without opening it, so a removal past the retry bound can delete
	// an entry no key here opens only if it is still that sign-in.
	Gen string `json:"gen,omitempty"`
}

// envelopeGen is the sign-in marker of a stored entry, read without
// opening it; "" when it has none.
func envelopeGen(data []byte) string {
	var env cacheEnvelope
	if json.Unmarshal(data, &env) != nil {
		return ""
	}
	return env.Gen
}

// cacheCodec turns entries into what a store holds and back. keys nil is an
// application store without a provider: plaintext JSON and SHA-256 slots.
type cacheCodec struct {
	keys CacheKeyProvider
}

// slot is the store key for one identifier in one namespace: never the
// identifier itself.
func (c cacheCodec) slot(namespace, id string) (string, error) {
	var sum []byte
	if c.keys == nil {
		digest := sha256.Sum256([]byte(namespace + "\x00" + id))
		sum = digest[:]
	} else {
		indexKey, err := c.keys.IndexKey()
		if err != nil {
			return "", err
		}
		mac := hmac.New(sha256.New, indexKey)
		mac.Write([]byte(namespace + "\x00" + id))
		sum = mac.Sum(nil)
	}
	return namespace + "/" + base64.RawURLEncoding.EncodeToString(sum), nil
}

func cacheAAD(namespace, slot, kid, gen string) []byte {
	parts := []string{cacheAADLabel, namespace, slot, kid}
	if gen != "" {
		// Only an entry that carries a marker binds one, so entries
		// written before the marker existed still open.
		parts = append(parts, gen)
	}
	var out []byte
	for _, part := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(part)))
		out = append(out, part...)
	}
	return out
}

func gcmFor(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("a cache key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// seal serialises value and, with a key, encrypts it with a fresh nonce.
func (c cacheCodec) seal(namespace, slot string, value any) ([]byte, error) {
	plain, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	if c.keys == nil {
		return plain, nil
	}
	defer wipe(plain)
	kid, key, err := c.keys.Current()
	if err != nil {
		return nil, err
	}
	aead, err := gcmFor(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	gen := ""
	if login, ok := value.(*Login); ok && login != nil {
		gen = login.Generation
	}
	ct := aead.Seal(nil, nonce, plain, cacheAAD(namespace, slot, kid, gen))
	return json.Marshal(cacheEnvelope{
		V:     1,
		Kid:   kid,
		Nonce: base64.RawURLEncoding.EncodeToString(nonce),
		CT:    base64.RawURLEncoding.EncodeToString(ct),
		Gen:   gen,
	})
}

// errCacheEntry is an entry that does not open because it is wrong: a
// malformed envelope, an authentication tag that fails (altered, moved to
// another slot), or a plaintext entry from before a key was configured. It
// is the only failure that deletes the entry.
var errCacheEntry = errors.New("the cache entry does not open")

// errCacheUnknownKey is an envelope under a key id the provider does not
// know. During a rolling rotation another process may already write under a
// key this one has not been given, so the entry is a miss and is kept.
var errCacheUnknownKey = errors.New("the cache entry is under a key this process does not hold")

// errCacheKeyUnavailable is a provider that failed (a KMS outage): the entry
// is kept and the read is an error, never a deletion.
var errCacheKeyUnavailable = errors.New("the cache key provider failed")

// open is seal's inverse. It answers one of the three errors above, never
// the detail.
func (c cacheCodec) open(namespace, slot string, data []byte, into any) error {
	if c.keys == nil {
		if json.Unmarshal(data, into) != nil {
			return errCacheEntry
		}
		return nil
	}
	var env cacheEnvelope
	if json.Unmarshal(data, &env) != nil || env.V != 1 || env.Kid == "" {
		return errCacheEntry
	}
	key, err := c.keys.ByID(env.Kid)
	if err != nil {
		return errCacheKeyUnavailable
	}
	if key == nil {
		return errCacheUnknownKey
	}
	aead, err := gcmFor(key)
	if err != nil {
		// The provider gave a key that is not an AES-256 key: its fault,
		// not the entry's, so the entry is kept.
		return errCacheKeyUnavailable
	}
	nonce, err1 := base64.RawURLEncoding.DecodeString(env.Nonce)
	ct, err2 := base64.RawURLEncoding.DecodeString(env.CT)
	if err1 != nil || err2 != nil || len(nonce) != aead.NonceSize() {
		return errCacheEntry
	}
	plain, err := aead.Open(nil, nonce, ct, cacheAAD(namespace, slot, env.Kid, env.Gen))
	if err != nil {
		return errCacheEntry
	}
	defer wipe(plain)
	if json.Unmarshal(plain, into) != nil {
		return errCacheEntry
	}
	return nil
}

// wipe overwrites b. Go copies strings and may move memory, so this is a
// best effort: it shortens the time a plaintext buffer lives, no more.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

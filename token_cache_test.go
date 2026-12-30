// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type captureLog struct {
	mu    sync.Mutex
	warns []string
}

func (c *captureLog) Info(string)  {}
func (c *captureLog) Error(string) {}
func (c *captureLog) Warn(m string) {
	c.mu.Lock()
	c.warns = append(c.warns, m)
	c.mu.Unlock()
}

func (c *captureLog) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.warns)
}

func randomKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func staticKeys(t *testing.T, keys map[string][]byte, current string, index []byte) *StaticCacheKeyProvider {
	t.Helper()
	provider, err := NewStaticCacheKeyProvider(keys, current, index)
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

func signInAs(t *testing.T, rp *RelyingParty, user, sessionID string) *Login {
	t.Helper()
	request, err := rp.AuthorizeOptions(AuthorizeOptions{LoginHint: user})
	if err != nil {
		t.Fatal(err)
	}
	_, location := manual(t, request.URL)
	login, err := rp.CompleteSession(queryOf(location), request, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	return login
}

// The default: no option set, the memory store holds only envelopes under
// hashed slots, no warning is logged, and sign-in, read and sign-out work.
func TestTokenCacheDefaultIsEncryptedAndNeedsNothing(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	log := &captureLog{}
	rp.SetLogger(log)
	login := completeSession(t, rp, "browser-cookie-1")
	memory, ok := rp.SessionStore().(*MemorySessionStore)
	if !ok {
		t.Fatalf("the default store is %T", rp.SessionStore())
	}
	memory.bytes.mu.Lock()
	for slot, entry := range memory.bytes.entries {
		if strings.Contains(slot, "browser-cookie-1") {
			t.Fatalf("a slot names the session: %s", slot)
		}
		for _, secret := range []string{login.AccessToken, login.RefreshToken, login.IDToken, login.Subject} {
			if bytes.Contains(entry.value, []byte(secret)) {
				t.Fatalf("slot %s holds plaintext", slot)
			}
		}
		var env cacheEnvelope
		if json.Unmarshal(entry.value, &env) != nil || env.V != 1 || env.Kid == "" || env.Nonce == "" || env.CT == "" {
			t.Fatalf("slot %s is not an envelope", slot)
		}
	}
	memory.bytes.mu.Unlock()
	held, err := rp.Session("browser-cookie-1")
	if err != nil || held == nil || held.AccessToken != login.AccessToken || held.CreatedAt == 0 {
		t.Fatalf("read back %v %v", held, err)
	}
	if _, err := rp.SessionAccessToken("browser-cookie-1"); err != nil {
		t.Fatal(err)
	}
	if err := rp.RemoveSession("browser-cookie-1"); err != nil {
		t.Fatal(err)
	}
	if memory.Len() != 0 || log.count() != 0 {
		t.Fatalf("%d sessions left, %d warnings", memory.Len(), log.count())
	}
}

// Two writes of one entry use two nonces; an envelope moved to another slot,
// altered, or under an unknown key reads as no session and is deleted.
func TestTokenCacheEnvelopeIsBoundToItsSlot(t *testing.T) {
	store := NewMemoryCacheStore(0)
	keys := staticKeys(t, map[string][]byte{"k1": randomKey(t)}, "k1", randomKey(t))
	cache := newByteCache(store, keys)
	login := &Login{Subject: "s", AccessToken: "at-secret", CreatedAt: nowSec(), LastUsedAt: nowSec()}
	if err := cache.save("a", login); err != nil {
		t.Fatal(err)
	}
	slotA, _ := cache.slot("a")
	first, _, _ := store.Get(slotA)
	_ = cache.save("a", login)
	second, _, _ := store.Get(slotA)
	var e1, e2 cacheEnvelope
	_ = json.Unmarshal(first, &e1)
	_ = json.Unmarshal(second, &e2)
	if e1.Nonce == e2.Nonce {
		t.Fatal("a nonce was reused")
	}
	slotB, _ := cache.slot("b")
	_ = store.Set(slotB, second)
	if got, _, _ := cache.load("b"); got != nil {
		t.Fatal("an envelope opened in another slot")
	}
	if data, _, _ := store.Get(slotB); data != nil {
		t.Fatal("the entry that did not open was kept")
	}
	// Alter a ciphertext byte, not a base64 character: the last character
	// of an unpadded encoding can carry bits the decoder ignores.
	ct, _ := base64.RawURLEncoding.DecodeString(e2.CT)
	ct[len(ct)/2] ^= 1
	e2.CT = base64.RawURLEncoding.EncodeToString(ct)
	altered, _ := json.Marshal(e2)
	_ = store.Set(slotA, altered)
	if got, _, _ := cache.load("a"); got != nil {
		t.Fatal("an altered envelope opened")
	}
	// A plaintext entry from before a key was configured is no session.
	plain := newByteCache(store, nil)
	_ = plain.save("c", login)
	slotC, _ := plain.slot("c")
	data, _, _ := store.Get(slotC)
	encryptedSlotC, _ := cache.slot("c")
	_ = store.Set(encryptedSlotC, data)
	if got, _, _ := cache.load("c"); got != nil {
		t.Fatal("a plaintext entry was accepted under a key")
	}
}

// Rotation: written under k1, still read after k2 becomes current; a
// provider that no longer has k1 reads it as no session.
func TestTokenCacheKeyRotation(t *testing.T) {
	store := NewMemoryCacheStore(0)
	k1, k2, index := randomKey(t), randomKey(t), randomKey(t)
	old := newByteCache(store, staticKeys(t, map[string][]byte{"k1": k1}, "k1", index))
	_ = old.save("s", &Login{Subject: "x", AccessToken: "a1"})
	rotated := newByteCache(store, staticKeys(t, map[string][]byte{"k1": k1, "k2": k2}, "k2", index))
	if got, _, _ := rotated.load("s"); got == nil || got.AccessToken != "a1" {
		t.Fatal("an entry under the previous key did not read")
	}
	_ = rotated.save("t", &Login{Subject: "y", AccessToken: "a2"})
	slot, _ := rotated.slot("t")
	data, _, _ := store.Get(slot)
	var env cacheEnvelope
	_ = json.Unmarshal(data, &env)
	if env.Kid != "k2" {
		t.Fatalf("written under %s", env.Kid)
	}
	retired := newByteCache(store, staticKeys(t, map[string][]byte{"k2": k2}, "k2", index))
	if got, _, _ := retired.load("s"); got != nil {
		t.Fatal("an entry under a retired key read")
	}
	if _, err := NewStaticCacheKeyProvider(map[string][]byte{"k": make([]byte, 16)}, "k", index); err == nil {
		t.Fatal("a 16-byte key was accepted")
	}
}

// An application SessionStore keeps working, keyed by slot, in the clear,
// with one warning; SetCacheStore without keys warns once too.
func TestTokenCacheApplicationStoresWarnOnce(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	log := &captureLog{}
	rp.SetLogger(log)
	store := &recordingStore{MemorySessionStore: NewMemorySessionStore()}
	rp.SetSessionStore(store)
	rp.SetSessionStore(store)
	completeSession(t, rp, "app-1")
	if _, err := rp.SessionAccessToken("app-1"); err != nil {
		t.Fatal(err)
	}
	if log.count() != 1 {
		t.Fatalf("%d warnings", log.count())
	}
	other := mustCreate(t, stub.config(nil))
	otherLog := &captureLog{}
	other.SetLogger(otherLog)
	other.SetCacheStore(NewMemoryCacheStore(0), nil)
	completeSession(t, other, "app-2")
	if _, err := other.SessionAccessToken("app-2"); err != nil || otherLog.count() != 1 {
		t.Fatalf("%v, %d warnings", err, otherLog.count())
	}
	keyed := mustCreate(t, stub.config(nil))
	keyedLog := &captureLog{}
	keyed.SetLogger(keyedLog)
	keyed.SetCacheStore(NewMemoryCacheStore(0), staticKeys(t, map[string][]byte{"k": randomKey(t)}, "k", randomKey(t)))
	completeSession(t, keyed, "app-3")
	if keyedLog.count() != 0 {
		t.Fatal("a keyed store warned")
	}
}

// Lifetimes are checked at the read; 0 turns one off.
func TestTokenCacheLifetimes(t *testing.T) {
	stub := startProvider(t)
	for _, tc := range []struct {
		name          string
		idle, abs     float64
		created, used float64
		gone          bool
	}{
		{"fresh", 3600, 7200, -10, -10, false},
		{"idle", 3600, 7200, -100, -3601, true},
		{"absolute", 3600, 7200, -7201, -5, true},
		{"idle off", 0, 7200, -100, -99999, false},
		{"absolute off", 3600, 0, -99999999, -5, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rp := mustCreate(t, stub.config(map[string]any{"sessionIdleTimeoutSec": tc.idle, "sessionAbsoluteLifetimeSec": tc.abs}))
			login := completeSession(t, rp, "s")
			now := nowSec()
			login.CreatedAt, login.LastUsedAt = now+tc.created, now+tc.used
			if err := rp.SessionStore().Set("s", login); err != nil {
				t.Fatal(err)
			}
			held, err := rp.Session("s")
			if err != nil || (held == nil) != tc.gone {
				t.Fatalf("held %v err %v", held != nil, err)
			}
			if tc.gone {
				if raw, _ := rp.SessionStore().Get("s"); raw != nil {
					t.Fatal("an expired entry was kept")
				}
				_, err := rp.SessionAccessToken("s")
				wantErr(t, err, "no such session")
			} else if tc.used < -lastUsedEvery && held.LastUsedAt < now-1 {
				t.Fatal("the last use was not written back")
			}
		})
	}
	if _, err := Create(stub.config(map[string]any{"sessionIdleTimeoutSec": -1})); err == nil {
		t.Fatal("a negative idle timeout was accepted")
	}
}

type sharedPair struct {
	stub     *providerStub
	one, two *RelyingParty
	store    *MemoryCacheStore
}

// twoProcesses is two relying parties over one backing store with the same
// keys, as two processes of one application.
func twoProcesses(t *testing.T) sharedPair {
	t.Helper()
	return twoProcessesHooked(t, nil)
}

// twoProcessesHooked fronts process one's token endpoint with hook.
func twoProcessesHooked(t *testing.T, hook func(path string, body []byte)) sharedPair {
	t.Helper()
	stub := startProvider(t)
	store := NewMemoryCacheStore(0)
	keys := map[string][]byte{"k": randomKey(t)}
	index := randomKey(t)
	one := mustCreate(t, stub.config(nil))
	if hook != nil {
		one = frontedProvider(t, stub, hook)
	}
	two := mustCreate(t, stub.config(nil))
	one.SetCacheStore(store, staticKeys(t, keys, "k", index))
	two.SetCacheStore(store, staticKeys(t, keys, "k", index))
	return sharedPair{stub: stub, one: one, two: two, store: store}
}

// Each event a receiver on one process takes removes exactly the sessions
// its subject names, made by either process, and nothing else.
func TestTokenCacheSharedSignalsRemoveExactlyTheirSessions(t *testing.T) {
	type session struct {
		id, user string
		on       int
	}
	// Alice has two provider sessions, sid-alice and sid-alice-2.
	sessions := []session{{"a1", "alice", 1}, {"a2", "alice|sid-alice-2", 2}, {"b1", "bob", 1}, {"c1", "carol", 2}}
	cases := []struct {
		event string
		subID func(iss string) map[string]any
		gone  []string
	}{
		{Event["sessionRevoked"], func(iss string) map[string]any {
			return map[string]any{"format": "complex", "user": map[string]any{"format": "iss_sub", "iss": iss, "sub": "alice"}, "session": map[string]any{"format": "opaque", "id": "sid-alice"}}
		}, []string{"a1"}},
		// Every event but session-revoked is about the person: a complex
		// subject that also names one session still ends all of them.
		{Event["accountDisabled"], func(iss string) map[string]any {
			return map[string]any{"format": "complex", "user": map[string]any{"format": "iss_sub", "iss": iss, "sub": "alice"}, "session": map[string]any{"format": "opaque", "id": "sid-alice"}}
		}, []string{"a1", "a2"}},
		{Event["credentialCompromise"], func(iss string) map[string]any {
			return map[string]any{"format": "complex", "user": map[string]any{"format": "iss_sub", "iss": iss, "sub": "alice"}, "session": map[string]any{"format": "opaque", "id": "sid-alice-2"}}
		}, []string{"a1", "a2"}},
		{Event["sessionRevoked"], func(iss string) map[string]any {
			return map[string]any{"format": "complex", "user": map[string]any{"format": "iss_sub", "iss": iss, "sub": "alice"}, "session": map[string]any{"format": "opaque", "id": "sid-nobody"}}
		}, nil},
		{Event["sessionRevoked"], func(iss string) map[string]any {
			return map[string]any{"format": "iss_sub", "iss": iss, "sub": "bob"}
		}, []string{"b1"}},
		{Event["credentialChange"], func(iss string) map[string]any {
			return map[string]any{"format": "iss_sub", "iss": iss, "sub": "alice"}
		}, []string{"a1", "a2"}},
		{Event["tokenClaimsChange"], func(iss string) map[string]any {
			return map[string]any{"format": "iss_sub", "iss": iss, "sub": "carol"}
		}, []string{"c1"}},
		{Event["sessionsRevoked"], func(iss string) map[string]any {
			return map[string]any{"format": "email", "email": "Bob@example.com"}
		}, []string{"b1"}},
		{Event["accountDisabled"], func(iss string) map[string]any {
			return map[string]any{"format": "iss_sub", "iss": iss, "sub": "alice"}
		}, []string{"a1", "a2"}},
		{Event["accountPurged"], func(iss string) map[string]any {
			return map[string]any{"format": "iss_sub", "iss": iss, "sub": "carol"}
		}, []string{"c1"}},
		{Event["credentialCompromise"], func(iss string) map[string]any {
			return map[string]any{"format": "iss_sub", "iss": iss, "sub": "bob"}
		}, []string{"b1"}},
		{Event["identifierChanged"], func(iss string) map[string]any {
			return map[string]any{"format": "email", "email": "carol@example.com"}
		}, []string{"c1"}},
		{Event["assuranceLevelChange"], func(iss string) map[string]any {
			return map[string]any{"format": "iss_sub", "iss": iss, "sub": "alice"}
		}, nil},
		{Event["accountDisabled"], func(string) map[string]any {
			return map[string]any{"format": "iss_sub", "iss": "https://elsewhere", "sub": "alice"}
		}, nil},
	}
	for i, tc := range cases {
		t.Run(fmt.Sprintf("%d %s", i, tc.event[strings.LastIndex(tc.event, "/")+1:]), func(t *testing.T) {
			pair := twoProcesses(t)
			for _, s := range sessions {
				rp := pair.one
				if s.on == 2 {
					rp = pair.two
				}
				signInAs(t, rp, s.user, s.id)
			}
			tx := startTransmitter(t)
			receiver, err := NewSignalsReceiver(tx.url, func([]string, SignalEvent) {}, ReceiverOptions{
				Headers:        func() map[string]string { return map[string]string{"authorization": "Bearer app-token"} },
				PollIntervalMs: 60000,
				Log:            quietLog{},
				Cache:          pair.two,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := receiver.Start(); err != nil {
				t.Fatal(err)
			}
			receiver.Stop()
			tx.deliver(tc.event, tc.subID(tx.url), nil, nil, "", "")
			if _, err := receiver.PollOnce(); err != nil {
				t.Fatal(err)
			}
			for _, s := range sessions {
				want := !containsString(tc.gone, s.id)
				for _, rp := range []*RelyingParty{pair.one, pair.two} {
					held, err := rp.Session(s.id)
					if err != nil || (held != nil) != want {
						t.Fatalf("%s seen from a process: held %v, want %v (%v)", s.id, held != nil, want, err)
					}
				}
			}
		})
	}
}

// Without a Cache (and no Client) a receiver clears no cache entry: the
// revocation is on only once the application configures it.
func TestTokenCacheReceiverWithoutCacheClearsNothing(t *testing.T) {
	pair := twoProcesses(t)
	signInAs(t, pair.one, "alice", "a1")
	tx := startTransmitter(t)
	receiver, err := NewSignalsReceiver(tx.url, func([]string, SignalEvent) {}, ReceiverOptions{
		Headers:        func() map[string]string { return map[string]string{"authorization": "Bearer app-token"} },
		PollIntervalMs: 60000,
		Log:            quietLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	receiver.Stop()
	tx.deliver(Event["accountDisabled"], map[string]any{"format": "iss_sub", "iss": tx.url, "sub": "alice"}, nil, nil, "", "")
	if _, err := receiver.PollOnce(); err != nil {
		t.Fatal(err)
	}
	if held, _ := pair.one.Session("a1"); held == nil {
		t.Fatal("a receiver with no cache removed a session")
	}
}

func expireSoon(t *testing.T, rp *RelyingParty, id string) {
	t.Helper()
	held, err := rp.SessionStore().Get(id)
	if err != nil || held == nil {
		t.Fatal("no session to expire")
	}
	held.ExpiresAt = nowSec() + 5
	if err := rp.SessionStore().Set(id, held); err != nil {
		t.Fatal(err)
	}
}

// Two processes refresh one session at once, many rounds, with a provider
// that rotates refresh tokens: every caller gets a token, the session
// survives, and the stored refresh token is the newest one.
func TestTokenCacheParallelRefreshAcrossProcesses(t *testing.T) {
	pair := twoProcesses(t)
	pair.stub.mu.Lock()
	pair.stub.rotateRefresh = true
	pair.stub.mu.Unlock()
	signInAs(t, pair.one, "alice", "shared")
	for round := 0; round < 10; round++ {
		expireSoon(t, pair.one, "shared")
		var failures int64
		release(8, func(g int) {
			rp := pair.one
			if g%2 == 1 {
				rp = pair.two
			}
			if access, err := rp.SessionAccessToken("shared"); err != nil || access.AccessToken == "" {
				atomic.AddInt64(&failures, 1)
				t.Logf("round %d: %v", round, err)
			}
		})
		if failures != 0 {
			t.Fatalf("round %d: %d callers failed", round, failures)
		}
		held, _ := pair.two.Session("shared")
		if held == nil {
			t.Fatalf("round %d: the session was lost", round)
		}
		pair.stub.mu.Lock()
		_, live := pair.stub.refresh[held.RefreshToken]
		pair.stub.mu.Unlock()
		if !live {
			t.Fatalf("round %d: the stored refresh token is not the provider's current one", round)
		}
	}
}

// invalid_grant after another process rotated the token uses what that
// process wrote; invalid_grant for the token still stored signs out.
func TestTokenCacheInvalidGrantRereadsTheStore(t *testing.T) {
	var pair sharedPair
	var interleave atomic.Bool
	pair = twoProcessesHooked(t, func(_ string, body []byte) {
		// Process two rotates the token while process one's refresh of the
		// same token is on its way to the provider.
		if strings.Contains(string(body), "grant_type=refresh_token") && interleave.CompareAndSwap(true, false) {
			if _, err := pair.two.SessionAccessToken("s"); err != nil {
				t.Errorf("process two: %v", err)
			}
		}
	})
	pair.stub.mu.Lock()
	pair.stub.rotateRefresh = true
	pair.stub.mu.Unlock()
	signInAs(t, pair.one, "alice", "s")
	expireSoon(t, pair.one, "s")
	interleave.Store(true)
	got, err := pair.one.SessionAccessToken("s")
	if err != nil {
		t.Fatal(err)
	}
	rotated, _ := pair.two.Session("s")
	if rotated == nil || got.AccessToken != rotated.AccessToken {
		t.Fatal("process one did not use the tokens process two wrote")
	}
	// The stored token is spent behind the cache's back: signed out.
	pair.stub.mu.Lock()
	delete(pair.stub.refresh, rotated.RefreshToken)
	pair.stub.mu.Unlock()
	expireSoon(t, pair.one, "s")
	_, err = pair.one.SessionAccessToken("s")
	if oe := wantErr(t, err, "refresh was refused"); oe.OAuthError != "invalid_grant" {
		t.Fatal(oe)
	}
	if held, _ := pair.two.Session("s"); held != nil {
		t.Fatal("a refused session was kept")
	}
}

// Sign-out and revocation in one process race refreshes in the other: a
// session removed stays removed.
func TestTokenCacheSignOutRacingRefreshAcrossProcesses(t *testing.T) {
	for round := 0; round < 20; round++ {
		pair := twoProcesses(t)
		signInAs(t, pair.one, "alice", "s")
		expireSoon(t, pair.one, "s")
		release(4, func(g int) {
			switch g {
			case 0:
				_ = pair.two.RemoveSession("s")
			case 1:
				_, _ = pair.two.RevokeCachedSessions("", "alice", "", false)
			default:
				_, _ = pair.one.SessionAccessToken("s")
			}
		})
		if held, _ := pair.one.Session("s"); held != nil {
			t.Fatalf("round %d: a removed session came back", round)
		}
	}
}

// The memory store under concurrent use with indexes and a bound.
func TestTokenCacheMemoryStoreBoundAndCAS(t *testing.T) {
	store := NewMemoryCacheStore(4)
	for i := 0; i < 10; i++ {
		_ = store.Set(fmt.Sprint(i), []byte("v"))
		if i%3 == 0 {
			_ = store.Delete(fmt.Sprint(i))
		}
	}
	if store.Len() > 4 {
		t.Fatalf("%d entries over a bound of 4", store.Len())
	}
	_, v, _ := store.Get("9")
	if ok, _ := store.CompareAndSet("9", v, []byte("w")); !ok {
		t.Fatal("CAS at the read version failed")
	}
	if ok, _ := store.CompareAndSet("9", v, []byte("x")); ok {
		t.Fatal("CAS at a stale version wrote")
	}
	if ok, _ := store.CompareAndSet("new", "", []byte("y")); !ok {
		t.Fatal("CAS of an absent slot failed")
	}
	var wins int64
	_, v, _ = store.Get("new")
	release(16, func(int) {
		if ok, _ := store.CompareAndSet("new", v, []byte("z")); ok {
			atomic.AddInt64(&wins, 1)
		}
	})
	if wins != 1 {
		t.Fatalf("%d CAS winners", wins)
	}
}

// Nothing printed holds a token, secret, session identifier or key.
func TestTokenCacheRedaction(t *testing.T) {
	stub := startProvider(t)
	stub.dpopAlgs = []string{"ES256"}
	rp := mustCreate(t, stub.config(map[string]any{"dpop": "auto"}))
	login := completeSession(t, rp, "cookie-value-xyz")
	txn, _ := rp.Authorize()
	access, _ := rp.SessionAccessToken("cookie-value-xyz")
	keys, _ := NewRandomCacheKeyProvider()
	static := staticKeys(t, map[string][]byte{"k": bytes.Repeat([]byte{0x41}, 32)}, "k", bytes.Repeat([]byte{0x42}, 32))
	values := []any{login, *login, access, txn, *txn, rp, keys, static, rp.SessionStore(), tokenResponse{AccessToken: login.AccessToken, RefreshToken: login.RefreshToken}}
	if rp.dpop != nil {
		values = append(values, rp.dpop)
	}
	secrets := []string{login.AccessToken, login.RefreshToken, login.IDToken, "cookie-value-xyz", txn.CodeVerifier, txn.Nonce, txn.State, testSecret, "AAAAAAAA", "QUFBQUFB"}
	for _, value := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			printed := fmt.Sprintf(verb, value)
			for _, secret := range secrets {
				if secret != "" && strings.Contains(printed, secret) {
					t.Fatalf("%s of %T printed a secret: %s", verb, value, printed)
				}
			}
		}
	}
	if !strings.Contains(fmt.Sprint(login), "Subject:"+login.Subject) {
		t.Fatal("redaction hid the subject too")
	}
	// Errors from the cache name no token either.
	_, err := rp.SessionAccessToken("no-such")
	if err == nil || strings.Contains(err.Error(), "no-such") {
		t.Fatalf("error %v", err)
	}
}

// Wiping: a destroyed random provider's keys are zero and its entries no
// longer open.
func TestTokenCacheDestroyWipesTheKey(t *testing.T) {
	keys, err := NewRandomCacheKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	key := keys.key
	cache := newByteCache(NewMemoryCacheStore(0), keys)
	_ = cache.save("s", &Login{AccessToken: "a"})
	keys.Destroy()
	if !bytes.Equal(key, make([]byte, 32)) {
		t.Fatal("the key bytes were not overwritten")
	}
	if got, _, _ := cache.load("s"); got != nil {
		t.Fatal("an entry opened after the key was destroyed")
	}
}

// The hardening helper is opt-in: nothing calls it, and calling it works
// where it is supported.
func TestHardenProcessIsOptIn(t *testing.T) {
	err := HardenProcess()
	switch runtime.GOOS {
	case "linux", "darwin", "freebsd", "netbsd", "openbsd":
		if err != nil {
			t.Fatal(err)
		}
	default:
		if err == nil {
			t.Fatal("an unsupported system reported hardening")
		}
	}
	if err := LockMemory(nil); err != nil {
		t.Fatal(err)
	}
}

// flakyKeys is a provider whose KMS can be down.
type flakyKeys struct {
	*StaticCacheKeyProvider
	down atomic.Bool
}

func (f *flakyKeys) ByID(kid string) ([]byte, error) {
	if f.down.Load() {
		return nil, fmt.Errorf("kms unavailable")
	}
	return f.StaticCacheKeyProvider.ByID(kid)
}

// A provider that fails (a KMS outage) is an error and keeps the entry; an
// envelope under a key id this process does not hold yet (a rolling
// rotation) is a miss and keeps the entry; only a failed tag or a
// malformed envelope deletes it.
func TestTokenCacheKeyFailuresKeepTheEntry(t *testing.T) {
	store := NewMemoryCacheStore(0)
	k1, k2, index := randomKey(t), randomKey(t), randomKey(t)
	flaky := &flakyKeys{StaticCacheKeyProvider: staticKeys(t, map[string][]byte{"k1": k1}, "k1", index)}
	cache := newByteCache(store, flaky)
	if err := cache.save("s", &Login{AccessToken: "a"}); err != nil {
		t.Fatal(err)
	}
	slot, _ := cache.slot("s")
	flaky.down.Store(true)
	if got, _, err := cache.load("s"); err == nil || got != nil {
		t.Fatalf("a provider outage read as %v, %v", got, err)
	}
	if data, _, _ := store.Get(slot); data == nil {
		t.Fatal("a provider outage deleted the entry")
	}
	flaky.down.Store(false)
	if got, _, err := cache.load("s"); err != nil || got == nil {
		t.Fatal("the entry did not read once the provider was back")
	}
	// Process two has k2 already and writes under it; process one has not
	// been given k2 yet.
	ahead := newByteCache(store, staticKeys(t, map[string][]byte{"k1": k1, "k2": k2}, "k2", index))
	_ = ahead.save("s", &Login{AccessToken: "b"})
	if got, _, err := cache.load("s"); err != nil || got != nil {
		t.Fatalf("an unknown key id read as %v, %v", got, err)
	}
	if got, _, _ := ahead.load("s"); got == nil || got.AccessToken != "b" {
		t.Fatal("an unknown key id deleted the entry for the process that holds the key")
	}
	// The index under an unknown key id is not rewritten by this process.
	login := &Login{Subject: "alice", AccessToken: "c"}
	_ = ahead.save("t", login)
	tSlot, _ := ahead.slot("t")
	_ = ahead.indexAdd(login, tSlot)
	if err := cache.indexAdd(&Login{Subject: "alice"}, slot); err == nil {
		t.Fatal("an index under an unknown key id was rewritten")
	}
	if removed, err := ahead.indexRemove("sub\x00alice", 0); err != nil || removed != 1 {
		t.Fatalf("the index lost a session: %d %v", removed, err)
	}
	// A failed tag deletes.
	_ = ahead.save("u", &Login{AccessToken: "d"})
	uSlot, _ := ahead.slot("u")
	data, _, _ := store.Get(uSlot)
	data[len(data)-4] ^= 1
	_ = store.Set(uSlot, data)
	if got, _, _ := ahead.load("u"); got != nil {
		t.Fatal("an altered entry read")
	}
	if data, _, _ := store.Get(uSlot); data != nil {
		t.Fatal("an altered entry was kept")
	}
}

// Two relying parties over one MemorySessionStore share its key: the key
// belongs to the store, not to the client.
func TestTokenCacheMemoryStoreKeyBelongsToTheStore(t *testing.T) {
	stub := startProvider(t)
	store := NewMemorySessionStore()
	one := mustCreate(t, stub.config(nil))
	two := mustCreate(t, stub.config(nil))
	one.SetSessionStore(store)
	two.SetSessionStore(store)
	login := completeSession(t, one, "shared-store")
	held, err := two.Session("shared-store")
	if err != nil || held == nil || held.AccessToken != login.AccessToken {
		t.Fatalf("the second client could not read the store: %v %v", held, err)
	}
}

// A refresh that read version v, overtaken by a revocation and a new
// sign-in under the same session id, does not write its tokens over the
// new sign-in: versions never repeat after a delete.
func TestTokenCacheRefreshDoesNotOverwriteASignInAfterRevocation(t *testing.T) {
	var pair sharedPair
	var interleave atomic.Bool
	var fresh atomic.Value
	pair = twoProcessesHooked(t, func(_ string, body []byte) {
		if strings.Contains(string(body), "grant_type=refresh_token") && interleave.CompareAndSwap(true, false) {
			if _, err := pair.two.RevokeCachedSessions("", "alice", "", false); err != nil {
				t.Errorf("revoke: %v", err)
			}
			fresh.Store(signInAs(t, pair.two, "alice", "s").AccessToken)
		}
	})
	signInAs(t, pair.one, "alice", "s")
	expireSoon(t, pair.one, "s")
	interleave.Store(true)
	_, _ = pair.one.SessionAccessToken("s")
	held, _ := pair.two.Session("s")
	if held == nil || held.AccessToken != fresh.Load().(string) {
		t.Fatal("the refresh wrote the revoked session's tokens over the new sign-in")
	}
	store := NewMemoryCacheStore(0)
	_ = store.Set("x", []byte("1"))
	_, v, _ := store.Get("x")
	_ = store.Delete("x")
	_ = store.Set("x", []byte("2"))
	if ok, _ := store.CompareAndSet("x", v, []byte("3")); ok {
		t.Fatal("a version from before a delete matched the slot written after it")
	}
}

// An index entry that outlives its session never removes the next person
// to hold that handle: sign-out takes the session out of the index, and a
// revocation opens each session and checks it is still the subject's.
func TestTokenCacheStaleIndexNeverRemovesAnotherPerson(t *testing.T) {
	pair := twoProcesses(t)
	signInAs(t, pair.one, "alice", "S")
	if err := pair.one.RemoveSession("S"); err != nil {
		t.Fatal(err)
	}
	signInAs(t, pair.two, "bob", "S")
	if removed, err := pair.one.RevokeCachedSessions("", "alice", "", false); err != nil || removed != 0 {
		t.Fatalf("revoking alice removed %d (%v)", removed, err)
	}
	if held, _ := pair.two.Session("S"); held == nil || held.Subject != "bob" {
		t.Fatal("bob's session went with alice's revocation")
	}
	// Overwriting a handle by a new sign-in drops the old person's entries.
	signInAs(t, pair.one, "carol", "T")
	signInAs(t, pair.two, "dave", "T")
	if removed, _ := pair.one.RevokeCachedSessions("sid-carol", "carol", "carol@example.com", false); removed != 0 {
		t.Fatal("carol's revocation removed dave's session")
	}
	// An index entry left behind by a write that bypassed the index (an
	// application writing the store itself) is checked, and skipped.
	cache := pair.one.sessionCache()
	signInAs(t, pair.one, "erin", "U")
	slot, _ := cache.slot("U")
	if err := cache.save("U", &Login{Subject: "frank", AccessToken: "f"}); err != nil {
		t.Fatal(err)
	}
	if removed, err := pair.one.RevokeCachedSessions("", "erin", "", false); err != nil || removed != 0 {
		t.Fatalf("a stale entry removed %d (%v)", removed, err)
	}
	if held, _, _ := cache.loadSlot(slot); held == nil || held.Subject != "frank" {
		t.Fatal("a stale index entry removed another person's session")
	}
	if slots, _, _, _ := cache.indexSlots("sub\x00erin"); len(slots) != 0 {
		t.Fatal("the stale entry was left in the index")
	}
}

// The bound counts sessions only. Index slots are not counted and never
// evicted while they name a session; a session the bound evicts leaves the
// index with it, so every session held can still be revoked.
func TestTokenCacheBoundCountsSessionsOnly(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	store := NewMemoryCacheStore(3)
	rp.SetCacheStore(store, staticKeys(t, map[string][]byte{"k": randomKey(t)}, "k", randomKey(t)))
	users := []string{"u0", "u1", "u2", "u3", "u4"}
	for i, user := range users {
		signInAs(t, rp, user, fmt.Sprint("s", i))
	}
	sessionsHeld, indexHeld := 0, 0
	store.mu.Lock()
	for slot := range store.entries {
		if isIndexSlot(slot) {
			indexHeld++
		} else {
			sessionsHeld++
		}
	}
	store.mu.Unlock()
	if sessionsHeld != 3 || indexHeld != 9 {
		t.Fatalf("%d sessions and %d index slots held over a bound of 3", sessionsHeld, indexHeld)
	}
	for i := 2; i < 5; i++ {
		if removed, err := rp.RevokeCachedSessions("", users[i], "", false); err != nil || removed != 1 {
			t.Fatalf("%s could not be revoked: %d %v", users[i], removed, err)
		}
	}
	if store.Len() != 0 {
		t.Fatalf("%d slots left after every session went", store.Len())
	}
}

// noCAS is a store without CompareAndSet.
type noCAS struct{ inner *MemoryCacheStore }

func (n noCAS) Get(slot string) ([]byte, string, error) { return n.inner.Get(slot) }

func (n noCAS) Set(slot string, value []byte) error { return n.inner.Set(slot, value) }

func (n noCAS) Delete(slot string) error { return n.inner.Delete(slot) }

// Without CompareAndSet, sign-ins at once for one person each land in the
// index, and one revocation removes all of them.
func TestTokenCacheIndexWithoutCAS(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	rp.SetCacheStore(noCAS{inner: NewMemoryCacheStore(0)}, staticKeys(t, map[string][]byte{"k": randomKey(t)}, "k", randomKey(t)))
	const n = 16
	release(n, func(i int) {
		request, err := rp.AuthorizeOptions(AuthorizeOptions{LoginHint: "alice"})
		if err != nil {
			return
		}
		_, location := manual(t, request.URL)
		_, _ = rp.CompleteSession(queryOf(location), request, fmt.Sprint("a", i))
	})
	if removed, err := rp.RevokeCachedSessions("", "alice", "", false); err != nil || removed != n {
		t.Fatalf("removed %d of %d (%v)", removed, n, err)
	}
}

// failingIndex refuses every write to an index slot.
type failingIndex struct{ *MemoryCacheStore }

func (f failingIndex) Set(slot string, value []byte) error {
	if isIndexSlot(slot) {
		return fmt.Errorf("index write refused")
	}
	return f.MemoryCacheStore.Set(slot, value)
}

func (f failingIndex) CompareAndSet(slot, expected string, next []byte) (bool, error) {
	if isIndexSlot(slot) {
		return false, fmt.Errorf("index write refused")
	}
	return f.MemoryCacheStore.CompareAndSet(slot, expected, next)
}

// A sign-in whose session cannot be filed in the revocation index fails,
// and leaves no session behind that no event could end.
func TestTokenCacheSignInFailsWhenTheIndexCannotBeWritten(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	store := NewMemoryCacheStore(0)
	rp.SetCacheStore(failingIndex{store}, staticKeys(t, map[string][]byte{"k": randomKey(t)}, "k", randomKey(t)))
	request, err := rp.AuthorizeOptions(AuthorizeOptions{LoginHint: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	_, location := manual(t, request.URL)
	if _, err := rp.CompleteSession(queryOf(location), request, "a1"); err == nil {
		t.Fatal("a sign-in the index does not name succeeded")
	}
	if store.Len() != 0 {
		t.Fatalf("%d slots left by a failed sign-in", store.Len())
	}
}

// A provider that gives a key of the wrong length is the provider's fault:
// the read is an error and the entry is kept.
func TestTokenCacheShortProviderKeyKeepsTheEntry(t *testing.T) {
	store := NewMemoryCacheStore(0)
	good, index := randomKey(t), randomKey(t)
	cache := newByteCache(store, staticKeys(t, map[string][]byte{"k": good}, "k", index))
	if err := cache.save("s", &Login{AccessToken: "a"}); err != nil {
		t.Fatal(err)
	}
	short := &StaticCacheKeyProvider{keys: map[string][]byte{"k": good[:16]}, current: "k", index: index}
	broken := newByteCache(store, short)
	if got, _, err := broken.load("s"); err == nil || got != nil {
		t.Fatalf("a short key read as %v, %v", got, err)
	}
	if got, _, _ := cache.load("s"); got == nil {
		t.Fatal("a short key deleted the entry")
	}
}

// A refresh that fails for a reason that is not the grant (the network, a
// server error) keeps the session for the next call; invalid_grant, with
// no newer token in the store, ends it.
func TestTokenCacheTransientRefreshErrorsKeepTheSession(t *testing.T) {
	stub := startProvider(t)
	var mode atomic.Value
	mode.Store("")
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/token" && strings.Contains(string(body), "grant_type=refresh_token") {
			switch mode.Load().(string) {
			case "503":
				w.WriteHeader(503)
				return
			case "drop":
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_ = conn.Close()
				}
				return
			case "invalid_grant":
				w.Header().Set("content-type", "application/json")
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
		}
		forwardTo(w, r, stub.url+r.URL.Path, body, 0)
	}))
	t.Cleanup(front.Close)
	meta := stub.metadata()
	meta["token_endpoint"] = front.URL + "/token"
	meta["jwks_uri"] = front.URL + "/jwks"
	rp, err := Create(stub.config(map[string]any{"metadata": meta, "metadataUrl": nil}))
	if err != nil {
		t.Fatal(err)
	}
	signInAs(t, rp, "alice", "a1")
	for _, failure := range []string{"503", "drop"} {
		expireSoon(t, rp, "a1")
		mode.Store(failure)
		if _, err := rp.SessionAccessToken("a1"); err == nil {
			t.Fatalf("%s: the refresh did not fail", failure)
		}
		if held, _ := rp.Session("a1"); held == nil {
			t.Fatalf("%s: a transient failure ended the session", failure)
		}
	}
	mode.Store("")
	if _, err := rp.SessionAccessToken("a1"); err != nil {
		t.Fatalf("the session did not refresh once the provider was back: %v", err)
	}
	expireSoon(t, rp, "a1")
	mode.Store("invalid_grant")
	if _, err := rp.SessionAccessToken("a1"); err == nil {
		t.Fatal("invalid_grant did not fail")
	}
	if held, _ := rp.Session("a1"); held != nil {
		t.Fatal("invalid_grant kept the session")
	}
	if removed, _ := rp.RevokeCachedSessions("", "alice", "", false); removed != 0 {
		t.Fatal("an ended session was still in the index")
	}
}

// The receiver's own SessionIndex is sealed and keyed by HMAC, and still
// finds, replaces and forgets sessions.
func TestSessionIndexIsSealedAndHashed(t *testing.T) {
	index := NewSessionIndex(0)
	index.Add(TrackedFromLogin("local-alice", &Login{Subject: "sub-alice", Email: "Alice@Example.com", Claims: verified, SID: "sid-alice"}, nil))
	index.Add(TrackedFromLogin("local-bob", &Login{Subject: "sub-bob", Email: "bob@example.com", Claims: verified, SID: "sid-bob"}, nil))
	secrets := []string{"local-alice", "sub-alice", "alice@example.com", "Alice@Example.com", "sid-alice"}
	for slot, entry := range index.sessions {
		for _, secret := range secrets {
			if strings.Contains(slot, secret) || bytes.Contains(entry.box, []byte(secret)) {
				t.Fatalf("%q is held in the clear", secret)
			}
		}
	}
	for key := range index.lookups {
		for _, secret := range secrets {
			if strings.Contains(key, secret) {
				t.Fatalf("%q is a lookup key", secret)
			}
		}
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if printed := fmt.Sprintf(verb, index); strings.Contains(printed, "alice") {
			t.Fatalf("%s printed the index", verb)
		}
	}
	if got := index.ByPerson("sub-alice"); len(got) != 1 || got[0] != "local-alice" {
		t.Fatalf("by person: %v", got)
	}
	if got := index.ByEmail("ALICE@example.com"); len(got) != 1 || got[0] != "local-alice" {
		t.Fatalf("by email: %v", got)
	}
	if got := index.ByIDPSession("sid-bob"); len(got) != 1 || got[0] != "local-bob" {
		t.Fatalf("by provider session: %v", got)
	}
	previous := index.Add(TrackedFromLogin("local-alice", &Login{Subject: "sub-carol"}, nil))
	if previous == nil || previous["person"] != "sub-alice" {
		t.Fatalf("the replaced session came back as %v", previous)
	}
	if len(index.ByPerson("sub-alice")) != 0 || len(index.ByIDPSession("sid-alice")) != 0 || len(index.ByPerson("sub-carol")) != 1 {
		t.Fatal("a replaced session is still filed under its old subject")
	}
	if gone := index.Remove("local-bob"); gone == nil || gone["email"] != "bob@example.com" {
		t.Fatalf("the removed session came back as %v", gone)
	}
	if len(index.ByEmail("bob@example.com")) != 0 || len(index.Live()) != 1 {
		t.Fatal("a removed session is still found")
	}
	past := nowSec() - 60
	index.Add(TrackedFromLogin("local-dave", &Login{Subject: "sub-dave"}, &past))
	if len(index.ByPerson("sub-dave")) != 0 || len(index.Live()) != 1 {
		t.Fatal("an expired session was found")
	}
}

// Only session-revoked is narrowed to one provider session in the
// receiver's own session lookup; every other event finds all of the
// person's sessions, even when its subject also names one session.
func TestSessionsForNarrowsOnlySessionRevoked(t *testing.T) {
	r := &SignalsReceiver{index: NewSessionIndex(0)}
	r.index.Add(TrackedFromLogin("a1", &Login{Subject: "alice", Email: "alice@example.com", Claims: verified, SID: "sid-1"}, nil))
	r.index.Add(TrackedFromLogin("a2", &Login{Subject: "alice", Email: "alice@example.com", Claims: verified, SID: "sid-2"}, nil))
	r.index.Add(TrackedFromLogin("b1", &Login{Subject: "bob", Email: "bob@example.com", Claims: verified, SID: "sid-3"}, nil))
	both := map[string]string{"person": "alice", "idpSession": "sid-1"}
	cases := []struct {
		event   string
		subject map[string]string
		want    []string
	}{
		{Event["sessionRevoked"], both, []string{"a1"}},
		{Event["sessionRevoked"], map[string]string{"person": "alice", "idpSession": "sid-none"}, nil},
		{Event["sessionRevoked"], map[string]string{"person": "alice"}, []string{"a1", "a2"}},
		{Event["accountDisabled"], both, []string{"a1", "a2"}},
		{Event["credentialCompromise"], both, []string{"a1", "a2"}},
		{Event["sessionsRevoked"], both, []string{"a1", "a2"}},
		{Event["accountPurged"], map[string]string{"email": "alice@example.com", "idpSession": "sid-2"}, []string{"a1", "a2"}},
		{Event["accountDisabled"], map[string]string{"idpSession": "sid-3"}, []string{"b1"}},
	}
	for i, tc := range cases {
		got := r.sessionsFor(tc.event, tc.subject)
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%d %s: got %v, want %v", i, tc.event, got, tc.want)
		}
	}
}

// downStore fails every read while down.
type downStore struct {
	*MemoryCacheStore
	down atomic.Bool
}

func (d *downStore) Get(slot string) ([]byte, string, error) {
	if d.down.Load() {
		return nil, "", fmt.Errorf("store unavailable")
	}
	return d.MemoryCacheStore.Get(slot)
}

type errorLog struct {
	mu     sync.Mutex
	errors []string
}

func (l *errorLog) Info(string) {}

func (l *errorLog) Warn(string) {}

func (l *errorLog) Error(m string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.errors = append(l.errors, m)
}

// A SET whose cache removal fails is neither acknowledged nor refused, so
// the transmitter delivers it again, and the removal is made once the store
// is back. Past the retry limit it is refused, logged at error level, and
// the removal is kept and made at a later poll.
func TestTokenCacheFailedRemovalIsTakenAgain(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	store := &downStore{MemoryCacheStore: NewMemoryCacheStore(0)}
	rp.SetCacheStore(store, staticKeys(t, map[string][]byte{"k": randomKey(t)}, "k", randomKey(t)))
	signInAs(t, rp, "alice", "a1")
	signInAs(t, rp, "bob", "b1")
	tx := startTransmitter(t)
	log := &errorLog{}
	receiver, err := NewSignalsReceiver(tx.url, func([]string, SignalEvent) {}, ReceiverOptions{
		Headers:        func() map[string]string { return map[string]string{"authorization": "Bearer app-token"} },
		PollIntervalMs: 60000,
		Log:            log,
		Cache:          rp,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	receiver.Stop()
	poll := func() {
		t.Helper()
		if _, err := receiver.PollOnce(); err != nil {
			t.Fatal(err)
		}
	}
	settled := func(jti string) (acked, refused bool) {
		tx.mu.Lock()
		defer tx.mu.Unlock()
		_, refused = tx.errs[jti]
		return containsString(tx.acked, jti), refused
	}
	store.down.Store(true)
	jti := tx.deliver(Event["accountDisabled"], map[string]any{"format": "iss_sub", "iss": tx.url, "sub": "alice"}, nil, nil, "", "")
	poll()
	poll()
	if acked, refused := settled(jti); acked || refused {
		t.Fatalf("a SET whose removal failed was settled: acked %v, refused %v", acked, refused)
	}
	store.down.Store(false)
	poll()
	poll()
	if acked, _ := settled(jti); !acked {
		t.Fatal("the SET was not acknowledged once the removal was made")
	}
	if held, _ := rp.Session("a1"); held != nil {
		t.Fatal("alice's session was kept")
	}
	// Past the limit: refused, logged, kept, and made at a later poll.
	store.down.Store(true)
	late := tx.deliver(Event["accountDisabled"], map[string]any{"format": "iss_sub", "iss": tx.url, "sub": "bob"}, nil, nil, "", "")
	poll()
	receiver.mu.Lock()
	pending := receiver.retrying[late]
	if pending == nil {
		receiver.mu.Unlock()
		t.Fatal("the failed SET is not being retried")
	}
	pending.first = time.Now().Add(-cacheRetryLimit - time.Minute)
	receiver.mu.Unlock()
	poll()
	poll()
	if _, refused := settled(late); !refused {
		t.Fatal("a SET past the retry limit was not refused")
	}
	log.mu.Lock()
	logged := len(log.errors) > 0 && strings.Contains(log.errors[len(log.errors)-1], late)
	log.mu.Unlock()
	if !logged {
		t.Fatal("giving up on the SET was not logged at error level with its jti")
	}
	store.down.Store(false)
	if held, _ := rp.Session("b1"); held == nil {
		t.Fatal("bob's session went while the store was down")
	}
	poll()
	if held, _ := rp.Session("b1"); held != nil {
		t.Fatal("the kept removal was not made at a later poll")
	}
}

// The index is written before the session, and a sign-in is filed even
// when a revocation of the same person runs between the two.
func TestTokenCacheSignInIsFiledBeforeItIsHeld(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	store := NewMemoryCacheStore(0)
	rp.SetCacheStore(store, staticKeys(t, map[string][]byte{"k": randomKey(t)}, "k", randomKey(t)))
	const n = 12
	release(2*n, func(i int) {
		if i < n {
			request, err := rp.AuthorizeOptions(AuthorizeOptions{LoginHint: "alice"})
			if err != nil {
				return
			}
			_, location := manual(t, request.URL)
			_, _ = rp.CompleteSession(queryOf(location), request, fmt.Sprint("a", i))
			return
		}
		_, _ = rp.RevokeCachedSessions("", "alice", "", false)
	})
	_, _ = rp.RevokeCachedSessions("", "alice", "", false)
	for i := 0; i < n; i++ {
		if held, _ := rp.Session(fmt.Sprint("a", i)); held != nil {
			t.Fatalf("a%d survived a revocation after every sign-in", i)
		}
	}
}

// Index slots orphaned by failures past the store's reach are swept once
// they pass the backstop, and the index of every live session is kept.
func TestTokenCacheIndexBackstopSweepsOrphans(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	store := NewMemoryCacheStore(2)
	rp.SetCacheStore(store, staticKeys(t, map[string][]byte{"k": randomKey(t)}, "k", randomKey(t)))
	cache := rp.sessionCache()
	// Orphans: index slots naming sessions that were deleted around the
	// index (a tampered entry, a sign-out that could not read it).
	for i := 0; i < 12; i++ {
		login := &Login{Subject: fmt.Sprint("ghost-", i), SID: fmt.Sprint("gs-", i), Email: fmt.Sprint("g", i, "@example.com"), Claims: verified}
		slot, _ := cache.slot(fmt.Sprint("g", i))
		_ = cache.indexAdd(login, slot)
	}
	if !store.indexOverBackstop() {
		t.Fatal("the orphans did not pass the backstop")
	}
	signInAs(t, rp, "alice", "a1")
	store.mu.Lock()
	indexes := store.indexes
	store.mu.Unlock()
	if indexes != 3 {
		t.Fatalf("%d index slots after the sweep, want alice's 3", indexes)
	}
	if removed, err := rp.RevokeCachedSessions("", "alice", "", false); err != nil || removed != 1 {
		t.Fatalf("alice's session lost its index: %d %v", removed, err)
	}
}

// At the bound an expired session goes before a live older one.
func TestTokenCacheBoundTakesExpiredFirst(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(map[string]any{"sessionIdleTimeoutSec": 3600}))
	store := NewMemoryCacheStore(2)
	rp.SetCacheStore(store, staticKeys(t, map[string][]byte{"k": randomKey(t)}, "k", randomKey(t)))
	signInAs(t, rp, "u0", "s0")
	signInAs(t, rp, "u1", "s1")
	cache := rp.sessionCache()
	stale, _, _ := cache.load("s1")
	stale.LastUsedAt = nowSec() - 7200
	if err := cache.save("s1", stale); err != nil {
		t.Fatal(err)
	}
	signInAs(t, rp, "u2", "s2")
	if held, _ := rp.Session("s0"); held == nil {
		t.Fatal("the oldest live session went before an idle one")
	}
	if held, _, _ := cache.load("s1"); held != nil {
		t.Fatal("the idle session was kept at the bound")
	}
}

// A cache SetCacheStore replaces is taken off its store's listeners.
func TestTokenCacheReplacedCacheStopsListening(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	store := NewMemoryCacheStore(0)
	keys := staticKeys(t, map[string][]byte{"k": randomKey(t)}, "k", randomKey(t))
	for i := 0; i < 3; i++ {
		rp.SetCacheStore(store, keys)
	}
	store.mu.Lock()
	listening := len(store.listeners)
	store.mu.Unlock()
	if listening != 1 {
		t.Fatalf("%d listeners after three SetCacheStore calls", listening)
	}
	rp.SetSessionStore(nil)
	store.mu.Lock()
	listening = len(store.listeners)
	store.mu.Unlock()
	if listening != 0 {
		t.Fatalf("%d listeners after leaving the store", listening)
	}
}

// A removal ends only sessions created by the event's time and a minute:
// one created 30 s after is ended, one created 120 s after is kept, and one
// whose creation time is unknown is ended. Reading a session never stamps
// its creation time.
func TestTokenCacheRevocationEndsOnlySessionsCreatedByTheEvent(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	cache := rp.sessionCache()
	iat := nowSec() - 600
	for id, created := range map[string]float64{"early": iat + 30, "late": iat + 120, "unknown": 0} {
		login := &Login{Subject: "alice", SID: "sid-alice", AccessToken: "a-" + id, CreatedAt: created, LastUsedAt: nowSec()}
		slot, _ := cache.slot(id)
		if err := cache.indexAdd(login, slot); err != nil {
			t.Fatal(err)
		}
		if err := cache.save(id, login); err != nil {
			t.Fatal(err)
		}
	}
	if held, _ := rp.Session("unknown"); held == nil || held.CreatedAt != 0 {
		t.Fatal("reading a session stamped its creation time")
	}
	removed, err := rp.revokeCreatedBy("", "alice", "", false, iat+revocationSkewSec)
	if err != nil || removed != 2 {
		t.Fatalf("removed %d (%v), want early and unknown", removed, err)
	}
	for id, want := range map[string]bool{"early": false, "late": true, "unknown": false} {
		if held, _ := rp.Session(id); (held != nil) != want {
			t.Fatalf("%s: held %v, want %v", id, held != nil, want)
		}
	}
	late := &Login{Subject: "bob", AccessToken: "b", CreatedAt: iat + 120, LastUsedAt: nowSec()}
	_ = cache.save("bob-late", late)
	if err := rp.removeSessionCreatedBy("bob-late", iat+revocationSkewSec); err != nil {
		t.Fatal(err)
	}
	if held, _ := rp.Session("bob-late"); held == nil {
		t.Fatal("a session created after the event was ended")
	}
}

// A revocation goes on past a session it cannot read (a key this process
// does not hold), removes the others, and reports the failure once.
func TestTokenCacheRevocationGoesOnPastAnUnreadableSession(t *testing.T) {
	store := NewMemoryCacheStore(0)
	k1, k2, index := randomKey(t), randomKey(t), randomKey(t)
	here := newByteCache(store, staticKeys(t, map[string][]byte{"k1": k1}, "k1", index))
	ahead := newByteCache(store, staticKeys(t, map[string][]byte{"k1": k1, "k2": k2}, "k2", index))
	for id, cache := range map[string]*sessionCache{"x1": ahead, "x2": here, "x3": here} {
		login := &Login{Subject: "alice", AccessToken: id}
		slot, _ := cache.slot(id)
		_ = cache.save(id, login)
		_ = ahead.indexAdd(login, slot)
	}
	// The index itself is under k2: rewrite it under k1 so this process
	// can read it, keeping its three slots.
	slots, _, _, _ := ahead.indexSlots("sub\x00alice")
	indexSlot, _ := here.codec.slot(indexNamespace, "sub\x00alice")
	sealed, _ := here.codec.seal(indexNamespace, indexSlot, indexEntry{Slots: slots})
	_ = store.Set(indexSlot, sealed)
	removed, err := here.indexRemove("sub\x00alice", 0)
	if removed != 2 || err == nil {
		t.Fatalf("removed %d (%v), want 2 and one error", removed, err)
	}
	if got, _, _ := ahead.load("x1"); got == nil {
		t.Fatal("the unreadable session was removed")
	}
}

// When one of an event's two local sessions cannot be removed, the
// callback is told of the one that was, the SET is left to be delivered
// again, and the retry that removes the other tells the callback of it.
func TestTokenCachePartialRemovalTellsTheCallback(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	signInAs(t, rp, "alice", "a1")
	signInAs(t, rp, "alice|sid-alice-2", "a2")
	tx := startTransmitter(t)
	var mu sync.Mutex
	var told [][]string
	receiver, err := NewSignalsReceiver(tx.url, func(ids []string, _ SignalEvent) {
		mu.Lock()
		told = append(told, append([]string(nil), ids...))
		mu.Unlock()
	}, ReceiverOptions{
		Headers:        func() map[string]string { return map[string]string{"authorization": "Bearer app-token"} },
		PollIntervalMs: 60000,
		Log:            quietLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	var stuck atomic.Bool
	stuck.Store(true)
	receiver.removeLocalHook = func(id string, notAfter float64) error {
		if id == "a2" && stuck.Load() {
			return fmt.Errorf("store unavailable")
		}
		return rp.removeSessionCreatedBy(id, notAfter)
	}
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	receiver.Stop()
	for _, id := range []string{"a1", "a2"} {
		login, _ := rp.Session(id)
		receiver.Track(TrackedFromLogin(id, login, nil))
	}
	jti := tx.deliver(Event["accountDisabled"], map[string]any{"format": "iss_sub", "iss": tx.url, "sub": "alice"}, nil, nil, "", "")
	poll := func() {
		t.Helper()
		if _, err := receiver.PollOnce(); err != nil {
			t.Fatal(err)
		}
	}
	acked := func() bool {
		tx.mu.Lock()
		defer tx.mu.Unlock()
		return containsString(tx.acked, jti)
	}
	poll()
	poll()
	mu.Lock()
	first := fmt.Sprint(told)
	mu.Unlock()
	if first != "[[a1]]" || acked() {
		t.Fatalf("after a partial failure the callback was told %s, acked %v", first, acked())
	}
	if held, _ := rp.Session("a1"); held != nil {
		t.Fatal("a1 was not removed")
	}
	stuck.Store(false)
	poll()
	poll()
	mu.Lock()
	all := fmt.Sprint(told)
	mu.Unlock()
	if all != "[[a1] [a2]]" || !acked() {
		t.Fatalf("after the retry the callback was told %s, acked %v", all, acked())
	}
	if held, _ := rp.Session("a2"); held != nil {
		t.Fatal("a2 was not removed by the retry")
	}
}

// The library's removals run before onEndSessions, which finds the
// sessions already gone; a callback that throws is logged and the SET is
// acknowledged, with the removals made.
func TestTokenCacheRemovalsRunBeforeTheCallback(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	signInAs(t, rp, "alice", "a1")
	tx := startTransmitter(t)
	var receiver *SignalsReceiver
	var trackedAtCallback, cachedAtCallback bool
	receiver, err := NewSignalsReceiver(tx.url, func(ids []string, _ SignalEvent) {
		trackedAtCallback = len(receiver.index.ByPerson("alice")) > 0
		held, _ := rp.Session("a1")
		cachedAtCallback = held != nil
		panic("the application's callback failed")
	}, ReceiverOptions{
		Headers:        func() map[string]string { return map[string]string{"authorization": "Bearer app-token"} },
		PollIntervalMs: 60000,
		Log:            quietLog{},
		Cache:          rp,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	receiver.Stop()
	login, _ := rp.Session("a1")
	receiver.Track(TrackedFromLogin("a1", login, nil))
	jti := tx.deliver(Event["accountDisabled"], map[string]any{"format": "iss_sub", "iss": tx.url, "sub": "alice"}, nil, nil, "", "")
	for i := 0; i < 2; i++ {
		if _, err := receiver.PollOnce(); err != nil {
			t.Fatal(err)
		}
	}
	if trackedAtCallback || cachedAtCallback {
		t.Fatalf("the callback ran before the removals: tracked %v, cached %v", trackedAtCallback, cachedAtCallback)
	}
	tx.mu.Lock()
	acked := containsString(tx.acked, jti)
	tx.mu.Unlock()
	if !acked {
		t.Fatal("the SET was not acknowledged after the callback threw")
	}
}

// The kept removals are bounded (the oldest dropped, with a log), retried
// a batch at a time with rotation, and the map of first failures is
// bounded: a SET evicted from it is refused when it fails again.
func TestTokenCacheRetryBounds(t *testing.T) {
	saved, savedBatch := maxCacheRetries, localRetryBatchSize
	maxCacheRetries, localRetryBatchSize = 3, 2
	t.Cleanup(func() { maxCacheRetries, localRetryBatchSize = saved, savedBatch })
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	store := &downStore{MemoryCacheStore: NewMemoryCacheStore(0)}
	rp.SetCacheStore(store, staticKeys(t, map[string][]byte{"k": randomKey(t)}, "k", randomKey(t)))
	log := &errorLog{}
	r := &SignalsReceiver{cache: rp, log: log}
	store.down.Store(true)
	op := func(i int) cacheRevocation {
		return cacheRevocation{event: Event["accountDisabled"], subject: map[string]string{"person": fmt.Sprint("p", i)}, revoke: true}
	}
	r.mu.Lock()
	for i := 0; i < 5; i++ {
		r.keepLocallyLocked([]cacheRevocation{op(i)})
	}
	kept := len(r.localRetries)
	first := r.localRetries[0].subject["person"]
	r.mu.Unlock()
	if kept != 3 || first != "p2" {
		t.Fatalf("kept %d starting at %s, want 3 starting at p2", kept, first)
	}
	if len(log.errors) != 2 {
		t.Fatalf("%d drops logged, want 2", len(log.errors))
	}
	r.reapplyLocalRetries()
	r.mu.Lock()
	order := []string{}
	for _, one := range r.localRetries {
		order = append(order, one.subject["person"])
	}
	r.mu.Unlock()
	if strings.Join(order, ",") != "p4,p2,p3" {
		t.Fatalf("after one poll the list is %v, want p4,p2,p3", order)
	}
	for i := 0; i < 4; i++ {
		if err := r.cacheFailed(fmt.Sprint("jti-", i), []cacheRevocation{op(10 + i)}, fmt.Errorf("down")); err == nil {
			t.Fatal("a failure was not reported")
		}
	}
	r.mu.Lock()
	_, evictedPast := r.pastBound["jti-0"]
	waiting := len(r.retrying)
	r.mu.Unlock()
	if !evictedPast || waiting != 3 {
		t.Fatalf("evicted past the bound %v, waiting %d", evictedPast, waiting)
	}
	if _, isRetry := r.cacheFailed("jti-0", []cacheRevocation{op(20)}, fmt.Errorf("down")).(*retryableSET); isRetry {
		t.Fatal("a SET evicted from the map was taken again as new")
	}
}

// With room for one SET waiting, a second failing SET pushes the first
// out, and the first is then past the bound: refused, never given a fresh
// window.
func TestTokenCacheEvictedSETIsPastTheBound(t *testing.T) {
	saved := maxCacheRetries
	maxCacheRetries = 1
	t.Cleanup(func() { maxCacheRetries = saved })
	r := &SignalsReceiver{log: &errorLog{}}
	ops := []cacheRevocation{{event: Event["accountDisabled"], subject: map[string]string{"person": "p"}, revoke: true}}
	if _, later := r.cacheFailed("first", ops, fmt.Errorf("down")).(*retryableSET); !later {
		t.Fatal("the first failure was not left for redelivery")
	}
	if _, later := r.cacheFailed("second", ops, fmt.Errorf("down")).(*retryableSET); !later {
		t.Fatal("the second failure was not left for redelivery")
	}
	if _, later := r.cacheFailed("first", ops, fmt.Errorf("down")).(*retryableSET); later {
		t.Fatal("a SET pushed out of the map was given a fresh window")
	}
}

// The per-poll budget is said once while removals wait, not every poll.
func TestTokenCacheRetryBudgetIsLoggedOnce(t *testing.T) {
	savedBatch := localRetryBatchSize
	localRetryBatchSize = 1
	t.Cleanup(func() { localRetryBatchSize = savedBatch })
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	store := &downStore{MemoryCacheStore: NewMemoryCacheStore(0)}
	rp.SetCacheStore(store, staticKeys(t, map[string][]byte{"k": randomKey(t)}, "k", randomKey(t)))
	store.down.Store(true)
	warns := &captureLog{}
	r := &SignalsReceiver{cache: rp, log: warns}
	r.mu.Lock()
	for i := 0; i < 3; i++ {
		r.keepLocallyLocked([]cacheRevocation{{event: Event["accountDisabled"], subject: map[string]string{"person": fmt.Sprint("p", i)}, revoke: true}})
	}
	r.mu.Unlock()
	for i := 0; i < 4; i++ {
		r.reapplyLocalRetries()
	}
	if warns.count() != 1 {
		t.Fatalf("the budget was logged %d times, want once", warns.count())
	}
}

// An application's sign-out never fails on a key problem: the slot is
// deleted without being decrypted.
func TestTokenCacheSignOutNeverFailsOnAKeyProblem(t *testing.T) {
	store := NewMemoryCacheStore(0)
	flaky := &flakyKeys{StaticCacheKeyProvider: staticKeys(t, map[string][]byte{"k1": randomKey(t)}, "k1", randomKey(t))}
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	rp.SetCacheStore(store, flaky)
	signInAs(t, rp, "alice", "a1")
	slot, _ := rp.sessionCache().slot("a1")
	flaky.down.Store(true)
	if err := rp.RemoveSession("a1"); err != nil {
		t.Fatalf("a sign-out failed on a key problem: %v", err)
	}
	if data, _, _ := store.Get(slot); data != nil {
		t.Fatal("the session was kept")
	}
}

// A SET whose event is older than the limit is past the bound at its first
// failure, even when its jti is not remembered.
func TestTokenCacheOldEventIsPastTheBound(t *testing.T) {
	r := &SignalsReceiver{log: &errorLog{}}
	old := []cacheRevocation{{event: Event["accountDisabled"], subject: map[string]string{"person": "p"}, revoke: true, notAfter: nowSec() - 20*60 + revocationSkewSec}}
	if _, later := r.cacheFailed("old", old, fmt.Errorf("down")).(*retryableSET); later {
		t.Fatal("a SET whose iat is past the limit was given a window")
	}
	fresh := []cacheRevocation{{event: Event["accountDisabled"], subject: map[string]string{"person": "p"}, revoke: true, notAfter: nowSec() - 60 + revocationSkewSec}}
	if _, later := r.cacheFailed("fresh", fresh, fmt.Errorf("down")).(*retryableSET); !later {
		t.Fatal("a recent SET was not left for redelivery")
	}
}

// An account-wide event whose subject names only a provider session ends
// every session of the person who owns it; with no owner known, only that
// sid's; session-revoked still ends only the one session.
func TestTokenCacheAccountEventNamingOnlyASidEndsThePerson(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	cache := rp.sessionCache()
	put := func(id string, login *Login) {
		slot, _ := cache.slot(id)
		if err := cache.indexAdd(login, slot); err != nil {
			t.Fatal(err)
		}
		if err := cache.save(id, login); err != nil {
			t.Fatal(err)
		}
	}
	reset := func() {
		put("a1", &Login{Subject: "alice", SID: "s1", AccessToken: "a1", LastUsedAt: nowSec()})
		put("a2", &Login{Subject: "alice", SID: "s2", AccessToken: "a2", LastUsedAt: nowSec()})
		put("b1", &Login{Subject: "bob", SID: "s3", AccessToken: "b1", LastUsedAt: nowSec()})
		put("n1", &Login{SID: "s9", AccessToken: "n1", LastUsedAt: nowSec()})
	}
	held := func() string {
		var out []string
		for _, id := range []string{"a1", "a2", "b1", "n1"} {
			if login, _ := rp.Session(id); login != nil {
				out = append(out, id)
			}
		}
		return strings.Join(out, ",")
	}
	reset()
	if removed, err := rp.RevokeCachedSessions("s1", "", "", false); err != nil || removed != 2 {
		t.Fatalf("removed %d (%v), want alice's two", removed, err)
	}
	if got := held(); got != "b1,n1" {
		t.Fatalf("held %s, want b1,n1", got)
	}
	if removed, err := rp.RevokeCachedSessions("s9", "", "", false); err != nil || removed != 1 {
		t.Fatalf("removed %d (%v), want the sid's one", removed, err)
	}
	reset()
	if removed, err := rp.RevokeCachedSessions("s1", "", "", true); err != nil || removed != 1 {
		t.Fatalf("session-revoked removed %d (%v), want one", removed, err)
	}
	if got := held(); got != "a2,b1,n1" {
		t.Fatalf("held %s, want a2,b1,n1", got)
	}

	r := &SignalsReceiver{index: NewSessionIndex(0)}
	r.index.Add(map[string]any{"local_id": "l1", "person": "alice", "idp_session": "s1"})
	r.index.Add(map[string]any{"local_id": "l2", "person": "alice", "idp_session": "s2"})
	r.index.Add(map[string]any{"local_id": "l3", "person": "bob", "idp_session": "s3"})
	r.index.Add(map[string]any{"local_id": "l9", "person": "", "idp_session": "s9"})
	for _, tc := range []struct{ event, sid, want string }{
		{Event["accountDisabled"], "s1", "l1,l2"},
		{Event["accountDisabled"], "s9", "l9"},
		{Event["sessionRevoked"], "s1", "l1"},
	} {
		got := r.sessionsFor(tc.event, map[string]string{"idpSession": tc.sid})
		sort.Strings(got)
		if strings.Join(got, ",") != tc.want {
			t.Errorf("%s %s: %v, want %s", tc.event, tc.sid, got, tc.want)
		}
	}
}

// A session this process cannot open (a key it does not hold) is not
// removed, and the removal is an error to try again, never a success.
func TestTokenCacheUnreadableSessionRemovalIsRetryable(t *testing.T) {
	store := NewMemoryCacheStore(0)
	k1, k2, index := randomKey(t), randomKey(t), randomKey(t)
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	rp.SetCacheStore(store, staticKeys(t, map[string][]byte{"k1": k1}, "k1", index))
	ahead := newByteCache(store, staticKeys(t, map[string][]byte{"k1": k1, "k2": k2}, "k2", index))
	_ = ahead.save("x1", &Login{Subject: "alice", AccessToken: "x1"})
	if err := rp.removeSessionCreatedBy("x1", nowSec()); err == nil {
		t.Fatal("a session that could not be read was reported removed")
	}
	if got, _, _ := ahead.load("x1"); got == nil {
		t.Fatal("the unreadable session was removed")
	}
}

// casHook runs once before the first CompareAndSet on an index slot:
// a sign-in landing between a revocation's read and its index write.
type casHook struct {
	*MemoryCacheStore
	once sync.Once
	hook func()
}

func (c *casHook) CompareAndSet(slot, version string, value []byte) (bool, error) {
	if strings.HasPrefix(slot, indexNamespace+"/") && c.hook != nil {
		c.once.Do(c.hook)
	}
	return c.MemoryCacheStore.CompareAndSet(slot, version, value)
}

// A session saved while a revocation settled its slot is removed if the
// event covers it, and filed again if it was created after.
func TestTokenCachePutBackRemovesACoveredSignIn(t *testing.T) {
	for _, tc := range []struct {
		name    string
		created float64
		held    bool
	}{{"covered", nowSec() - 600, false}, {"after", nowSec() + 600, true}} {
		t.Run(tc.name, func(t *testing.T) {
			stub := startProvider(t)
			rp := mustCreate(t, stub.config(nil))
			store := &casHook{MemoryCacheStore: NewMemoryCacheStore(0)}
			rp.SetCacheStore(store, staticKeys(t, map[string][]byte{"k": randomKey(t)}, "k", randomKey(t)))
			cache := rp.sessionCache()
			login := &Login{Subject: "alice", AccessToken: "x", CreatedAt: tc.created, LastUsedAt: nowSec()}
			slot, _ := cache.slot("x")
			if err := cache.indexAdd(login, slot); err != nil {
				t.Fatal(err)
			}
			store.once = sync.Once{}
			store.hook = func() { _ = cache.save("x", login) }
			removed, err := cache.indexRemove("sub\x00alice", nowSec())
			if err != nil {
				t.Fatal(err)
			}
			if held, _ := rp.Session("x"); (held != nil) != tc.held || (removed == 1) == tc.held {
				t.Fatalf("held %v, removed %d", held != nil, removed)
			}
			if tc.held {
				slots, _, _, _ := cache.indexSlots("sub\x00alice")
				if !containsString(slots, slot) {
					t.Fatal("a sign-in after the event was not filed again")
				}
			}
		})
	}
}

// The backstop sweep looks at sweepBatch index slots per call, and a
// session slot a sign-in filed meanwhile is put back.
func TestTokenCacheSweepIsIncrementalAndFilesAgain(t *testing.T) {
	saved := sweepBatch
	sweepBatch = 4
	t.Cleanup(func() { sweepBatch = saved })
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	store := NewMemoryCacheStore(2)
	rp.SetCacheStore(store, staticKeys(t, map[string][]byte{"k": randomKey(t)}, "k", randomKey(t)))
	cache := rp.sessionCache()
	for i := 0; i < 12; i++ {
		login := &Login{Subject: fmt.Sprint("ghost-", i), SID: fmt.Sprint("gs-", i), Email: fmt.Sprint("g", i, "@example.com"), Claims: verified}
		slot, _ := cache.slot(fmt.Sprint("g", i))
		_ = cache.indexAdd(login, slot)
	}
	count := func() int {
		store.mu.Lock()
		defer store.mu.Unlock()
		return store.indexes
	}
	cache.sweepIndex()
	if got := count(); got != 32 {
		t.Fatalf("%d index slots after one call, want 36-4", got)
	}
	for i := 0; i < 20 && count() > 0; i++ {
		cache.sweepIndex()
	}
	if got := count(); got != 0 {
		t.Fatalf("%d index slots left after the sweep", got)
	}
	// fileAgain: a slot dropped from an index while its session was being
	// saved goes back.
	login := &Login{Subject: "alice", AccessToken: "a", LastUsedAt: nowSec()}
	_ = cache.save("a1", login)
	slot, _ := cache.slot("a1")
	indexSlot, _ := cache.codec.slot(indexNamespace, "sub\x00alice")
	cache.fileAgain(slot, indexSlot)
	if slots, _, _, _ := cache.indexSlots("sub\x00alice"); !containsString(slots, slot) {
		t.Fatal("the session was not filed again")
	}
}

// An entry kept without a creation time gets FirstSeenAt at its first
// read; its absolute lifetime counts from then, and an event still counts
// it as created before.
func TestTokenCacheFirstSeenAtStartsTheLifetime(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(map[string]any{"sessionAbsoluteLifetimeSec": 3600}))
	cache := rp.sessionCache()
	old := &Login{Subject: "alice", AccessToken: "a", LastUsedAt: nowSec()}
	slot, _ := cache.slot("old")
	_ = cache.indexAdd(old, slot)
	_ = cache.save("old", old)
	held, err := rp.Session("old")
	if err != nil || held == nil || held.FirstSeenAt <= 0 || held.CreatedAt != 0 {
		t.Fatalf("first read: %+v %v", held, err)
	}
	if removed, err := rp.revokeCreatedBy("", "alice", "", false, nowSec()-600); err != nil || removed != 1 {
		t.Fatalf("FirstSeenAt made the entry one created after the event: %d %v", removed, err)
	}
	expired := &Login{Subject: "bob", AccessToken: "b", FirstSeenAt: nowSec() - 3700, LastUsedAt: nowSec()}
	_ = cache.save("expired", expired)
	if held, _ := rp.Session("expired"); held != nil {
		t.Fatal("an entry past its lifetime from FirstSeenAt was held")
	}
}

// A SET that first failed more than cacheRetryLimit ago and was never
// delivered again is given up on at the next poll.
func TestTokenCacheUndeliveredRetryIsGivenUp(t *testing.T) {
	log := &errorLog{}
	r := &SignalsReceiver{log: log}
	op := cacheRevocation{event: Event["accountDisabled"], subject: map[string]string{"person": "p"}, revoke: true}
	r.retrying = map[string]*cacheRetry{
		"old":   {first: time.Now().Add(-cacheRetryLimit - time.Minute), ops: []cacheRevocation{op}, attempts: 1},
		"fresh": {first: time.Now(), ops: []cacheRevocation{op}, attempts: 1},
	}
	r.retryOrder = []string{"gone", "old", "fresh"}
	r.reapplyLocalRetries()
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, past := r.pastBound["old"]; !past || r.retrying["old"] != nil {
		t.Fatal("the old SET was not given up on")
	}
	if r.retrying["fresh"] == nil {
		t.Fatal("the fresh SET was given up on")
	}
	if len(log.errors) != 1 {
		t.Fatalf("%d errors logged, want 1", len(log.errors))
	}
}

// Within the bound, a session filed under the person that this process
// cannot open is not deleted and the removal fails. Past the bound, the
// retry deletes the entries captured at the first failure that still
// carry the same sign-in marker; a newer sign-in in the slot is kept.
func TestTokenCachePastTheBoundRemovesOnlyTheSameSignIn(t *testing.T) {
	store := NewMemoryCacheStore(0)
	k1, k2, index := randomKey(t), randomKey(t), randomKey(t)
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	rp.SetCacheStore(store, staticKeys(t, map[string][]byte{"k1": k1}, "k1", index))
	ahead := newByteCache(store, staticKeys(t, map[string][]byte{"k1": k1, "k2": k2}, "k2", index))
	put := func(id, gen string) string {
		login := &Login{Subject: "alice", AccessToken: id, Generation: gen, LastUsedAt: nowSec()}
		slot, _ := ahead.slot(id)
		_ = ahead.save(id, login)
		return slot
	}
	put("x1", "gen-1")
	put("x2", "gen-2")
	if gen := envelopeGen(func() []byte { s, _ := ahead.slot("x1"); d, _, _ := store.Get(s); return d }()); gen != "gen-1" {
		t.Fatalf("the envelope carries marker %q", gen)
	}
	log := &errorLog{}
	r := &SignalsReceiver{cache: rp, client: rp, log: log}
	op := cacheRevocation{event: Event["accountDisabled"], localIDs: []string{"x1", "x2"}, notAfter: nowSec()}
	left, err := r.apply(op)
	if !left.listed {
		t.Fatal("a removal of local sessions was not listed")
	}
	if err == nil || !errors.Is(err, errRevokeUnread) || len(left.captured) != 2 {
		t.Fatalf("within the bound: %v, %d captured", err, len(left.captured))
	}
	for _, id := range []string{"x1", "x2"} {
		if got, _, _ := ahead.load(id); got == nil {
			t.Fatalf("%s was deleted within the bound", id)
		}
	}
	// x2 is signed in again meanwhile: a newer marker in the same slot.
	put("x2", "gen-3")
	past := r.pastTheBound([]cacheRevocation{*left}, time.Time{})[0]
	if rest, err := r.apply(past); err != nil {
		t.Fatalf("past the bound: %v %+v", err, rest)
	}
	if got, _, _ := ahead.load("x1"); got != nil {
		t.Fatal("the captured sign-in was kept past the bound")
	}
	if got, _, _ := ahead.load("x2"); got == nil || got.Generation != "gen-3" {
		t.Fatal("a newer sign-in was deleted past the bound")
	}
}

// A sign-in gets a marker, a touch and a refresh keep it, and an entry
// kept without one gets one at its first read.
func TestTokenCacheSignInMarkerIsKept(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	login := signInAs(t, rp, "alice", "a1")
	held, _ := rp.Session("a1")
	if held == nil || held.Generation == "" || (login.Generation != "" && login.Generation != held.Generation) {
		t.Fatalf("sign-in marker %+v", held)
	}
	cache := rp.sessionCache()
	stale, version, _ := cache.load("a1")
	stale.LastUsedAt = nowSec() - 3600
	_, _ = cache.swap("a1", version, stale)
	touched, _ := rp.Session("a1")
	if touched == nil || touched.Generation != held.Generation {
		t.Fatal("a touch changed the marker")
	}
	_ = cache.save("old", &Login{Subject: "bob", AccessToken: "b", LastUsedAt: nowSec()})
	if old, _ := rp.Session("old"); old == nil || old.Generation == "" {
		t.Fatal("an entry kept without a marker did not get one at its first read")
	}
}

// Past the bound, a removal whose first failure could not read the
// person's list stays pending until an attempt reads it; that listing is
// the capture. An unreadable session not captured is a newer sign-in,
// kept and not a failure. A kept removal is dropped at its deadline.
func TestTokenCacheTheFirstReadableListingIsTheCapture(t *testing.T) {
	store := NewMemoryCacheStore(0)
	k1, k2, index := randomKey(t), randomKey(t), randomKey(t)
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	rp.SetCacheStore(store, staticKeys(t, map[string][]byte{"k1": k1}, "k1", index))
	here := rp.sessionCache()
	ahead := newByteCache(store, staticKeys(t, map[string][]byte{"k1": k1, "k2": k2}, "k2", index))
	put := func(id, gen string) {
		login := &Login{Subject: "alice", AccessToken: id, Generation: gen, LastUsedAt: nowSec()}
		slot, _ := ahead.slot(id)
		_ = ahead.save(id, login)
		_ = ahead.indexAdd(login, slot)
	}
	readable := func() {
		slots, _, _, _ := ahead.indexSlots("sub\x00alice")
		indexSlot, _ := here.codec.slot(indexNamespace, "sub\x00alice")
		sealed, _ := here.codec.seal(indexNamespace, indexSlot, indexEntry{Slots: slots})
		_ = store.Set(indexSlot, sealed)
	}
	put("x1", "gen-1")
	log := &errorLog{}
	r := &SignalsReceiver{cache: rp, client: rp, log: log}
	op := r.pastTheBound([]cacheRevocation{{event: Event["accountDisabled"], subject: map[string]string{"person": "alice"}, revoke: true, notAfter: nowSec()}}, time.Time{})[0]
	op.deadline = time.Now().Add(time.Minute)
	left, err := r.apply(op)
	if err == nil || left == nil || left.listed || len(left.captured) != 0 {
		t.Fatalf("an unread list: %v %+v", err, left)
	}
	if got, _, _ := ahead.load("x1"); got == nil {
		t.Fatal("a session was deleted before its list was read")
	}
	readable()
	if left.deadline != op.deadline {
		t.Fatal("an attempt that read no list moved the deadline")
	}
	if rest, err := r.apply(*left); err != nil {
		t.Fatalf("the first readable listing: %v %+v", err, rest)
	}
	if got, _, _ := ahead.load("x1"); got != nil {
		t.Fatal("the session captured by the first readable listing was kept")
	}
	listedOp := *left
	listedOp.listed, listedOp.captured = true, []unreadEntry{{slot: "gone", gen: "gen-1"}}
	put("x3", "gen-3")
	readable()
	if rest, err := r.apply(listedOp); err != nil {
		t.Fatalf("a session not captured failed the removal: %v %+v", err, rest)
	}
	if got, _, _ := ahead.load("x3"); got == nil {
		t.Fatal("a newer sign-in was deleted")
	}
	lapsed := listedOp
	lapsed.deadline = time.Now().Add(-time.Second)
	r.localRetries = []cacheRevocation{lapsed}
	r.reapplyLocalRetries()
	r.mu.Lock()
	n := len(r.localRetries)
	r.mu.Unlock()
	if n != 0 || len(log.errors) != 1 {
		t.Fatalf("%d kept, %d logged; want the lapsed removal dropped and logged once", n, len(log.errors))
	}
}

// verified marks an address the provider verified.
var verified = map[string]any{"email_verified": true}

// An address is filed and matched only when the provider verified it.
func TestTokenCacheEmailIsMatchedOnlyWhenVerified(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(nil))
	cache := rp.sessionCache()
	put := func(id string, login *Login) {
		slot, _ := cache.slot(id)
		_ = cache.indexAdd(login, slot)
		_ = cache.save(id, login)
	}
	put("v", &Login{Subject: "alice", Email: "a@example.com", Claims: verified, AccessToken: "v", LastUsedAt: nowSec()})
	put("u", &Login{Subject: "mallory", Email: "a@example.com", Claims: map[string]any{"email_verified": false}, AccessToken: "u", LastUsedAt: nowSec()})
	put("n", &Login{SID: "s-n", Email: "a@example.com", AccessToken: "n", LastUsedAt: nowSec()})
	if removed, err := rp.RevokeCachedSessions("", "", "A@example.com", false); err != nil || removed != 1 {
		t.Fatalf("removed %d (%v), want only the verified one", removed, err)
	}
	if held, _ := rp.Session("u"); held == nil {
		t.Fatal("an unverified address was matched")
	}
	// As an owner: a sid's session with only an unverified address names
	// nobody, so only that sid's sessions go.
	if removed, err := rp.RevokeCachedSessions("s-n", "", "", false); err != nil || removed != 1 {
		t.Fatalf("removed %d (%v), want the sid's one", removed, err)
	}
	if held, _ := rp.Session("u"); held == nil {
		t.Fatal("an unverified owner address ended another session")
	}
	index := NewSessionIndex(0)
	index.Add(TrackedFromLogin("l1", &Login{Subject: "x", Email: "b@example.com"}, nil))
	index.Add(TrackedFromLogin("l2", &Login{Subject: "y", Email: "b@example.com", Claims: verified}, nil))
	if got := index.ByEmail("b@example.com"); strings.Join(got, ",") != "l2" {
		t.Fatalf("ByEmail %v, want l2", got)
	}
}

// sessionCASFails refuses every compare-and-set on a session slot.
type sessionCASFails struct {
	*MemoryCacheStore
}

func (s *sessionCASFails) CompareAndSet(slot, version string, value []byte) (bool, error) {
	if strings.HasPrefix(slot, sessionNamespace+"/") {
		return false, fmt.Errorf("refused")
	}
	return s.MemoryCacheStore.CompareAndSet(slot, version, value)
}

// A kept removal's deadline is the later of the bound and now, plus the
// absolute lifetime and the skew; a later listing that becomes the
// capture moves it out again.
func TestTokenCacheKeptRemovalDeadline(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(map[string]any{"sessionAbsoluteLifetimeSec": 3600}))
	r := &SignalsReceiver{cache: rp, client: rp, log: &errorLog{}}
	near := func(got, want time.Time) bool {
		d := got.Sub(want)
		return d > -2*time.Second && d < 2*time.Second
	}
	extra := 3600*time.Second + 60*time.Second
	if got := r.keptDeadline(time.Now().Add(-20 * time.Minute)); !near(got, time.Now().Add(extra)) {
		t.Fatalf("bound passed: %v", time.Until(got))
	}
	if got := r.keptDeadline(time.Now().Add(-5 * time.Minute)); !near(got, time.Now().Add(10*time.Minute+extra)) {
		t.Fatalf("bound ahead: %v", time.Until(got))
	}
	if got := r.keptDeadline(time.Now().Add(-cacheRetryLimit)); !near(got, time.Now().Add(extra)) {
		t.Fatalf("at the bound: %v", time.Until(got))
	}

	store := &sessionCASFails{MemoryCacheStore: NewMemoryCacheStore(0)}
	k1, k2, index := randomKey(t), randomKey(t), randomKey(t)
	rp.SetCacheStore(store, staticKeys(t, map[string][]byte{"k1": k1}, "k1", index))
	here := rp.sessionCache()
	ahead := newByteCache(store, staticKeys(t, map[string][]byte{"k1": k1, "k2": k2}, "k2", index))
	login := &Login{Subject: "alice", AccessToken: "x", Generation: "g", LastUsedAt: nowSec()}
	slot, _ := ahead.slot("x")
	_ = ahead.save("x", login)
	indexSlot, _ := here.codec.slot(indexNamespace, "sub\x00alice")
	sealed, _ := here.codec.seal(indexNamespace, indexSlot, indexEntry{Slots: []string{slot}})
	_ = store.Set(indexSlot, sealed)
	op := cacheRevocation{event: Event["accountDisabled"], subject: map[string]string{"person": "alice"}, revoke: true, notAfter: nowSec(), pastBound: true, deadline: time.Now().Add(time.Minute)}
	left, err := r.apply(op)
	if err == nil || left == nil || !left.listed || len(left.captured) != 1 {
		t.Fatalf("the listing that became the capture: %v %+v", err, left)
	}
	if !near(left.deadline, time.Now().Add(extra)) {
		t.Fatalf("the deadline was not moved out: %v", time.Until(left.deadline))
	}
}

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

// The concurrency suite. Goroutines are released together and rounds are
// repeated so that `go test -race` sees a data race; each test takes a few
// seconds at most. CI runs it with -race, with and without -tags iyapep.

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// release starts n goroutines at once and waits for them all.
func release(n int, body func(g int)) {
	var ready, done sync.WaitGroup
	gate := make(chan struct{})
	ready.Add(n)
	done.Add(n)
	for g := 0; g < n; g++ {
		go func(g int) {
			defer done.Done()
			ready.Done()
			<-gate
			body(g)
		}(g)
	}
	ready.Wait()
	close(gate)
	done.Wait()
}

// forwardTo sends a request on to target after delay and copies the answer.
func forwardTo(w http.ResponseWriter, r *http.Request, target string, body []byte, delay time.Duration) {
	time.Sleep(delay)
	req, _ := http.NewRequest(r.Method, target, bytes.NewReader(body))
	req.Header = r.Header.Clone()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		w.WriteHeader(502)
		return
	}
	defer res.Body.Close()
	for k, v := range res.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, res.Body)
}

// frontedProvider puts a front in front of the stub's token and JWKS
// endpoints, which calls hook on each request before forwarding it.
func frontedProvider(t *testing.T, stub *providerStub, hook func(path string, body []byte)) *RelyingParty {
	t.Helper()
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		hook(r.URL.Path, body)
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
	return rp
}

// Sixteen users sign in at once on one RelyingParty. Each ends with their
// own session, subject and tokens; one user's sign-out leaves the others.
func TestConcurrencyManyUsersSignInAtOnce(t *testing.T) {
	stub := startProvider(t)
	rp, err := Create(stub.config(nil))
	if err != nil {
		t.Fatal(err)
	}
	const n = 16
	logins := make([]*Login, n)
	errs := make([]error, n)
	release(n, func(i int) {
		user := "user-" + strconv.Itoa(i)
		txn, err := rp.AuthorizeOptions(AuthorizeOptions{LoginHint: user})
		if err != nil {
			errs[i] = err
			return
		}
		_, location := manual(t, txn.URL)
		logins[i], errs[i] = rp.CompleteSession(queryOf(location), txn, "")
	})
	sessions := map[string]bool{}
	tokens := map[string]bool{}
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("user %d: %v", i, errs[i])
		}
		user := "user-" + strconv.Itoa(i)
		if logins[i].Subject != user || logins[i].Email != user+"@example.com" {
			t.Fatalf("user %d signed in as %q (%q)", i, logins[i].Subject, logins[i].Email)
		}
		if sessions[logins[i].Session] || tokens[logins[i].AccessToken] {
			t.Fatalf("user %d shares a session or a token", i)
		}
		sessions[logins[i].Session] = true
		tokens[logins[i].AccessToken] = true
	}
	var wrong int64
	release(n*3, func(g int) {
		i := g % n
		held, err := rp.SessionAccessToken(logins[i].Session)
		if err != nil || held.AccessToken != logins[i].AccessToken {
			atomic.AddInt64(&wrong, 1)
		}
		login, _ := rp.Session(logins[i].Session)
		if login == nil || login.Subject != logins[i].Subject {
			atomic.AddInt64(&wrong, 1)
		}
	})
	if wrong != 0 {
		t.Fatalf("%d reads answered another user's session", wrong)
	}
	if err := rp.RemoveSession(logins[0].Session); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		held, _ := rp.Session(logins[i].Session)
		if (held == nil) != (i == 0) {
			t.Fatalf("after user-0 signed out, user %d's session present=%v", i, held != nil)
		}
	}
}

// The same callback delivered by eight goroutines at once: exactly one
// completes the sign-in, over many rounds.
func TestConcurrencyACodeIsSpentOnce(t *testing.T) {
	stub := startProvider(t)
	rp, err := Create(stub.config(nil))
	if err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 25; round++ {
		txn, err := rp.Authorize()
		if err != nil {
			t.Fatal(err)
		}
		_, location := manual(t, txn.URL)
		query := queryOf(location)
		var wins int64
		release(8, func(int) {
			if _, err := rp.Complete(query, txn); err == nil {
				atomic.AddInt64(&wins, 1)
			}
		})
		if wins != 1 {
			t.Fatalf("round %d: %d goroutines completed one sign-in", round, wins)
		}
	}
}

// A sign-out while the session's refresh is in flight: the refresh must
// not write the session back.
func TestConcurrencyRemoveDuringRefreshDoesNotResurrect(t *testing.T) {
	stub := startProvider(t)
	stub.expiresIn = 10 // under the 30 s margin: every call refreshes
	entered := make(chan struct{}, 1)
	gate := make(chan struct{})
	rp := frontedProvider(t, stub, func(_ string, body []byte) {
		if strings.Contains(string(body), "grant_type=refresh_token") {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-gate
		}
	})
	txn, _ := rp.Authorize()
	_, location := manual(t, txn.URL)
	login, err := rp.CompleteSession(queryOf(location), txn, "")
	if err != nil {
		t.Fatal(err)
	}
	refreshed := make(chan error)
	go func() {
		_, err := rp.SessionAccessToken(login.Session)
		refreshed <- err
	}()
	<-entered
	removed := make(chan error)
	go func() { removed <- rp.RemoveSession(login.Session) }()
	time.Sleep(50 * time.Millisecond)
	close(gate)
	<-refreshed
	if err := <-removed; err != nil {
		t.Fatal(err)
	}
	if held, _ := rp.Session(login.Session); held != nil {
		t.Fatal("a sign-out during a refresh was undone: the session is back with fresh tokens")
	}
}

// A session removed from a shared store by another process during the
// refresh is not written back either.
func TestConcurrencyRefreshDoesNotRewriteASessionGoneFromTheStore(t *testing.T) {
	stub := startProvider(t)
	stub.expiresIn = 10
	store := NewMemorySessionStore()
	var sid atomic.Value
	sid.Store("")
	rp := frontedProvider(t, stub, func(_ string, body []byte) {
		if strings.Contains(string(body), "grant_type=refresh_token") {
			_ = store.Delete(sid.Load().(string)) // another process signs out
		}
	})
	rp.SetSessionStore(store)
	txn, _ := rp.Authorize()
	_, location := manual(t, txn.URL)
	login, err := rp.CompleteSession(queryOf(location), txn, "")
	if err != nil {
		t.Fatal(err)
	}
	sid.Store(login.Session)
	if _, err := rp.SessionAccessToken(login.Session); err == nil {
		t.Fatal("the refresh of a removed session succeeded")
	}
	if store.Len() != 0 {
		t.Fatal("the refresh wrote a removed session back")
	}
}

// Ten parallel refreshes of one session spend the refresh token once.
func TestConcurrencyParallelRefreshesOfOneSessionSpendItOnce(t *testing.T) {
	stub := startProvider(t)
	stub.expiresIn = 3600
	var grants int64
	rp := frontedProvider(t, stub, func(_ string, body []byte) {
		if strings.Contains(string(body), "grant_type=refresh_token") {
			atomic.AddInt64(&grants, 1)
		}
	})
	txn, _ := rp.Authorize()
	_, location := manual(t, txn.URL)
	login, err := rp.CompleteSession(queryOf(location), txn, "")
	if err != nil {
		t.Fatal(err)
	}
	expired := *login
	expired.ExpiresAt = nowSec() + 5
	if err := rp.SessionStore().Set(login.Session, &expired); err != nil {
		t.Fatal(err)
	}
	var failures int64
	release(10, func(int) {
		if _, err := rp.SessionAccessToken(login.Session); err != nil {
			atomic.AddInt64(&failures, 1)
		}
	})
	if grants != 1 || failures != 0 {
		t.Fatalf("%d refresh grants and %d failures; want 1 and 0", grants, failures)
	}
}

// Sixteen goroutines ask for the client-credentials token at once: one grant.
func TestConcurrencyClientCredentialsIsSingleFlight(t *testing.T) {
	stub := startProvider(t)
	var grants int64
	rp := frontedProvider(t, stub, func(_ string, body []byte) {
		if strings.Contains(string(body), "grant_type=client_credentials") {
			atomic.AddInt64(&grants, 1)
			time.Sleep(50 * time.Millisecond)
		}
	})
	var failures int64
	release(16, func(int) {
		token, err := rp.ClientCredentials("ssf.manage")
		if err != nil || token.AccessToken != "cc-token" {
			atomic.AddInt64(&failures, 1)
		}
	})
	if grants != 1 || failures != 0 {
		t.Fatalf("%d client-credentials grants and %d failures; want 1 and 0", grants, failures)
	}
}

// Sixteen verifications that found the key set wanting refetch it once.
func TestConcurrencyKeySetRefetchIsSingleFlight(t *testing.T) {
	stub := startProvider(t)
	var fetches int64
	rp := frontedProvider(t, stub, func(path string, _ []byte) {
		if path == "/jwks" {
			atomic.AddInt64(&fetches, 1)
			time.Sleep(50 * time.Millisecond)
		}
	})
	_, generation, err := rp.keys()
	if err != nil {
		t.Fatal(err)
	}
	var failures int64
	release(16, func(int) {
		if keys, err := rp.refetchKeys(generation); err != nil || len(keys) == 0 {
			atomic.AddInt64(&failures, 1)
		}
	})
	if fetches != 2 || failures != 0 {
		t.Fatalf("%d key-set fetches and %d failures; want 2 (the first and one refetch) and 0", fetches, failures)
	}
	// Concurrent first use fetches once as well.
	fresh := frontedProvider(t, stub, func(path string, _ []byte) {
		if path == "/jwks" {
			atomic.AddInt64(&fetches, 1)
		}
	})
	before := atomic.LoadInt64(&fetches)
	release(16, func(int) { _, _, _ = fresh.keys() })
	if got := atomic.LoadInt64(&fetches) - before; got != 1 {
		t.Fatalf("concurrent first use fetched the key set %d times", got)
	}
}

// The memory store under concurrent set, get and delete loses nothing.
func TestConcurrencySessionStoreUnderConcurrentUse(t *testing.T) {
	store := NewMemorySessionStore()
	const n = 16
	var wrong int64
	release(n, func(g int) {
		for i := 0; i < 200; i++ {
			id := "s-" + strconv.Itoa(g) + "-" + strconv.Itoa(i)
			_ = store.Set(id, &Login{Subject: id})
			if held, _ := store.Get(id); held == nil || held.Subject != id {
				atomic.AddInt64(&wrong, 1)
			}
			if i%2 == 1 {
				_ = store.Delete(id)
			}
			_ = store.Len()
		}
	})
	if wrong != 0 || store.Len() != n*100 {
		t.Fatalf("%d wrong reads, %d entries; want 0 and %d", wrong, store.Len(), n*100)
	}
}

// A session-revoked for alice while alice and bob are signed in ends
// alice's sessions only.
func TestConcurrencyRevocationForOneUserEndsOnlyTheirSessions(t *testing.T) {
	tx := startTransmitter(t)
	var mu sync.Mutex
	ended := map[string]bool{}
	receiver, err := NewSignalsReceiver(tx.url, func(ids []string, _ SignalEvent) {
		mu.Lock()
		for _, id := range ids {
			ended[id] = true
		}
		mu.Unlock()
	}, ReceiverOptions{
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
	t.Cleanup(receiver.Stop)
	release(16, func(g int) {
		person := "urn:uuid:alice"
		if g%2 == 1 {
			person = "urn:uuid:bob"
		}
		receiver.Track(map[string]any{"local_id": "L-" + strconv.Itoa(g), "person": person, "idp_session": "IDP-" + strconv.Itoa(g)})
	})
	tx.deliver(Event["sessionRevoked"], map[string]any{"format": "iss_sub", "iss": tx.url, "sub": "urn:uuid:alice"}, nil, nil, "", "")
	var polls sync.WaitGroup
	polls.Add(1)
	go func() {
		defer polls.Done()
		_, _ = receiver.PollOnce()
	}()
	release(4, func(int) { _, _ = receiver.PollOnce() })
	polls.Wait()
	mu.Lock()
	defer mu.Unlock()
	for g := 0; g < 16; g++ {
		id := "L-" + strconv.Itoa(g)
		if ended[id] != (g%2 == 0) {
			t.Fatalf("session %s (alice=%v) ended=%v", id, g%2 == 0, ended[id])
		}
	}
}

// Many goroutines track and untrack sessions of one person. Whatever the
// interleaving, the person is subscribed while a session is tracked and
// unsubscribed once none is.
func TestConcurrencyTrackAndUntrackKeepTheSubscription(t *testing.T) {
	tx := startTransmitter(t)
	tx.subjects = true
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
	t.Cleanup(receiver.Stop)
	last := func() string {
		calls := tx.calls()
		for i := len(calls) - 1; i >= 0; i-- {
			if sub, _ := calls[i].body["subject"].(map[string]any); sub != nil && sub["sub"] == "urn:uuid:alice" {
				return calls[i].path
			}
		}
		return ""
	}
	for round := 0; round < 5; round++ {
		release(12, func(g int) {
			for i := 0; i < 10; i++ {
				id := "a-" + strconv.Itoa(round) + "-" + strconv.Itoa(g) + "-" + strconv.Itoa(i)
				receiver.Track(map[string]any{"local_id": id, "person": "urn:uuid:alice"})
				receiver.Untrack(id)
			}
		})
		if path := last(); !strings.HasSuffix(path, "/remove") {
			t.Fatalf("round %d: nothing is tracked but the last subject call was %q", round, path)
		}
		receiver.Track(map[string]any{"local_id": "keep", "person": "urn:uuid:alice"})
		if path := last(); !strings.HasSuffix(path, "/add") {
			t.Fatalf("round %d: a session is tracked but the last subject call was %q", round, path)
		}
		receiver.Untrack("keep")
	}
}

// Poll and Stop racing each other end cleanly.
func TestConcurrencyPollAndStop(t *testing.T) {
	tx := startTransmitter(t)
	for round := 0; round < 10; round++ {
		receiver, err := NewSignalsReceiver(tx.url, func([]string, SignalEvent) {}, ReceiverOptions{
			Headers:        func() map[string]string { return map[string]string{"authorization": "Bearer app-token"} },
			PollIntervalMs: 1000,
			Log:            quietLog{},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := receiver.Start(); err != nil {
			t.Fatal(err)
		}
		release(6, func(g int) {
			if g == 0 {
				receiver.Stop()
				return
			}
			_, _ = receiver.PollOnce()
			receiver.Track(map[string]any{"local_id": "p-" + strconv.Itoa(g), "person": "urn:uuid:p"})
			_ = receiver.Stream()
		})
		receiver.Stop()
	}
}

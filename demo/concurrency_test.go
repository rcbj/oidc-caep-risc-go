// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rcbj/oidc-caep-risc-go"
)

func signedInApp(users int) *app {
	a := &app{sessions: map[string]*session{}, secret: []byte("s"), loaded: true}
	for i := 0; i < users; i++ {
		user := "user-" + strconv.Itoa(i)
		a.sessions["sid-"+user] = &session{
			Login:   &oidc.Login{Subject: user, PreferredUsername: user, Email: user + "@example.com"},
			Expires: float64(time.Now().Unix()) + 3600,
		}
	}
	return a
}

func revoked(subject map[string]string) oidc.SignalEvent {
	return oidc.SignalEvent{Type: oidc.Event["sessionRevoked"], Subject: subject}
}

// Alice is the only person signed in. A session-revoked about Bob, whom
// this process does not hold, must not sign her out.
func TestConcurrencyRevocationForAnotherUserLeavesTheSoleSession(t *testing.T) {
	a := &app{sessions: map[string]*session{}, secret: []byte("s")}
	a.sessions["alice-sid"] = &session{Login: &oidc.Login{Subject: "alice"}, Expires: float64(time.Now().Unix()) + 3600}
	a.rememberLiveEvent(revoked(map[string]string{"person": "bob", "email": "bob@example.com"}))
	if _, ok := a.sessions["alice-sid"]; !ok {
		t.Fatal("a session-revoked about bob signed alice out")
	}
}

// A session-revoked for one user, by sub or by email, ends that user's
// sessions and nobody else's.
func TestConcurrencyRevocationEndsOnlyTheNamedUser(t *testing.T) {
	a := signedInApp(4)
	a.sessions["sid-user-1-b"] = &session{Login: &oidc.Login{Subject: "user-1"}, Expires: float64(time.Now().Unix()) + 3600}
	a.rememberLiveEvent(revoked(map[string]string{"person": "user-1"}))
	a.rememberLiveEvent(revoked(map[string]string{"email": "USER-2@example.com"}))
	for sid, want := range map[string]bool{"sid-user-0": true, "sid-user-1": false, "sid-user-1-b": false, "sid-user-2": false, "sid-user-3": true} {
		if _, ok := a.sessions[sid]; ok != want {
			t.Fatalf("%s present=%v, want %v", sid, ok, want)
		}
	}
	if len(a.events) != 2 {
		t.Fatalf("every event is still shown: %d", len(a.events))
	}
}

// Eight users poll /live-status in parallel with their own cookies while
// events arrive: each sees only their own sign-in, and only the revoked
// user is signed out.
func TestConcurrencyLiveStatusIsPerUser(t *testing.T) {
	const users = 8
	a := signedInApp(users)
	var wrong int64
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for g := 0; g < users; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			<-gate
			user := "user-" + strconv.Itoa(g)
			for i := 0; i < 50; i++ {
				req := httptest.NewRequest(http.MethodGet, "/live-status", nil)
				req.AddCookie(&http.Cookie{Name: cookieSession, Value: "sid-" + user})
				rec := httptest.NewRecorder()
				a.route(rec, req)
				var body map[string]any
				_ = json.Unmarshal(rec.Body.Bytes(), &body)
				signedIn, _ := body["signedIn"].(bool)
				if g == 0 && !signedIn {
					continue // user-0 is revoked below
				}
				if !signedIn || body["sub"] != user {
					atomic.AddInt64(&wrong, 1)
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-gate
		for i := 0; i < 50; i++ {
			a.rememberLiveEvent(revoked(map[string]string{"person": "somebody-else"}))
			a.rememberLiveEvent(oidc.SignalEvent{Type: oidc.Event["credentialChange"], Subject: map[string]string{"person": "user-3"}})
		}
		a.rememberLiveEvent(revoked(map[string]string{"person": "user-0"}))
	}()
	close(gate)
	wg.Wait()
	if wrong != 0 {
		t.Fatalf("%d /live-status answers were not the caller's own sign-in", wrong)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.sessions["sid-user-0"]; ok || len(a.sessions) != users-1 {
		t.Fatalf("after user-0's revocation %d sessions remain (user-0 present=%v)", len(a.sessions), ok)
	}
}

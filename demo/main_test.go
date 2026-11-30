// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rcbj/oidc-caep-risc-go"
)

func TestMessageEscapesTheProblemText(t *testing.T) {
	got := message("Sign-in failed", `access_denied: {"error":"x\"><script>alert(1)</script>"}`, "Start again")
	if strings.Contains(got, "<script>") || strings.Contains(got, `"><`) {
		t.Fatalf("problem text not escaped: %s", got)
	}
	for _, want := range []string{"<h1>Sign-in failed</h1>", `<p class="problem">access_denied: {&#34;error&#34;:`, `&lt;script&gt;`, `<p><a href="/">Start again</a></p>`} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %s", want, got)
		}
	}
	if strings.Contains(message("Something went wrong", "boom", ""), "<a ") {
		t.Fatal("an empty link still drew a link")
	}
}

func TestPagesCarryThePepNav(t *testing.T) {
	got := page("Title", "<h1>x</h1>")
	for _, want := range []string{`class="site-nav"`, `href="/attribute-protected"`, `href="/orders/42"`, `href="/"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in %s", want, got)
		}
	}
}

func TestProtectedPages(t *testing.T) {
	application := &app{sessions: map[string]*session{}, secret: []byte("test-secret")}
	for _, path := range []string{"/attribute-protected", "/orders/42"} {
		rec := httptest.NewRecorder()
		application.route(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "<h1>Sign in first</h1>") || !strings.Contains(rec.Body.String(), "site-nav") {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
	}
	application.loaded = true
	application.sessions["sid"] = &session{
		Login:   &oidc.Login{Subject: "user-1", PreferredUsername: "user-1"},
		Expires: float64(time.Now().Unix()) + 3600,
	}
	for _, path := range []string{"/attribute-protected", "/orders/42"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(&http.Cookie{Name: "oidc_session", Value: "sid"})
		rec := httptest.NewRecorder()
		application.route(rec, req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "No decision could be asked for.") || !strings.Contains(rec.Body.String(), "<h1>Not allowed</h1>") {
			t.Fatalf("signed in %s: %d %s", path, rec.Code, rec.Body.String())
		}
	}
	for _, path := range []string{"/orders/", "/orders/a/b"} {
		rec := httptest.NewRecorder()
		application.route(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s: %d", path, rec.Code)
		}
	}
}

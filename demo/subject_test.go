// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package main

import (
	"testing"

	"github.com/rcbj/oidc-caep-risc-go"
)

// An event's address names a demo session only when it was verified.
func TestSessionIsSubjectMatchesOnlyAVerifiedEmail(t *testing.T) {
	subject := map[string]string{"email": "A@example.com"}
	unverified := &session{Login: &oidc.Login{Subject: "u", Email: "a@example.com"}, Userinfo: map[string]any{"email": "a@example.com"}}
	if sessionIsSubject(unverified, subject) {
		t.Fatal("an unverified address was matched")
	}
	fromToken := &session{Login: &oidc.Login{Subject: "u", Email: "a@example.com", Claims: map[string]any{"email_verified": true}}}
	if !sessionIsSubject(fromToken, subject) {
		t.Fatal("a verified address in the sign-in was not matched")
	}
	fromUserinfo := &session{Login: &oidc.Login{Subject: "u"}, Userinfo: map[string]any{"email": "a@example.com", "email_verified": true}}
	if !sessionIsSubject(fromUserinfo, subject) {
		t.Fatal("a verified address in UserInfo was not matched")
	}
}

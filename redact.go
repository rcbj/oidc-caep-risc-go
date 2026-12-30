// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"fmt"
	"strings"
)

// Redaction: no token, refresh token, client secret, cache key or private
// key is printed by fmt, whatever the verb (%v, %+v, %#v, %s, %q). Each type
// that holds one implements fmt.Formatter, fmt.Stringer and fmt.GoStringer.
// JSON is left alone on purpose: an application SessionStore may serialise
// Login with encoding/json, and redacting that would lose its tokens.

const redacted = "[redacted]"

func secretField(name, value string) string {
	if value == "" {
		return name + ":"
	}
	return name + ":" + redacted
}

func writeRedacted(f fmt.State, text string) {
	_, _ = f.Write([]byte(text))
}

func (l Login) String() string {
	return "oidc.Login{" + strings.Join([]string{
		"Subject:" + l.Subject,
		"Issuer:" + l.Issuer,
		secretField("Session", l.Session),
		"TokenType:" + l.TokenType,
		secretField("AccessToken", l.AccessToken),
		secretField("IDToken", l.IDToken),
		secretField("RefreshToken", l.RefreshToken),
		fmt.Sprintf("ExpiresAt:%v", l.ExpiresAt),
		"Scope:" + l.Scope,
	}, " ") + "}"
}

func (l Login) GoString() string { return l.String() }

func (l Login) Format(f fmt.State, _ rune) { writeRedacted(f, l.String()) }

func (a Access) String() string {
	return "oidc.Access{" + strings.Join([]string{
		"TokenType:" + a.TokenType,
		secretField("AccessToken", a.AccessToken),
		fmt.Sprintf("ExpiresAt:%v", a.ExpiresAt),
		"Scope:" + a.Scope,
	}, " ") + "}"
}

func (a Access) GoString() string { return a.String() }

func (a Access) Format(f fmt.State, _ rune) { writeRedacted(f, a.String()) }

func (t Transaction) String() string {
	return "oidc.Transaction{" + strings.Join([]string{
		secretField("State", t.State),
		secretField("Nonce", t.Nonce),
		secretField("CodeVerifier", t.CodeVerifier),
		"RedirectURI:" + t.RedirectURI,
	}, " ") + "}"
}

func (t Transaction) GoString() string { return t.String() }

func (t Transaction) Format(f fmt.State, _ rune) { writeRedacted(f, t.String()) }

func (t tokenResponse) String() string {
	return "oidc.tokenResponse{" + strings.Join([]string{
		"TokenType:" + t.TokenType,
		secretField("AccessToken", t.AccessToken),
		secretField("IDToken", t.IDToken),
		secretField("RefreshToken", t.RefreshToken),
	}, " ") + "}"
}

func (t tokenResponse) GoString() string { return t.String() }

func (t tokenResponse) Format(f fmt.State, _ rune) { writeRedacted(f, t.String()) }

// The relying party holds the client secret and private keys in its
// configuration; it prints as its client id and issuer only. It is used by
// pointer: a RelyingParty holds locks, so printing one by value copies them,
// which go vet's copylocks check reports at the caller, and value receivers
// here would make every print of the pointer copy them too.
func (rp *RelyingParty) String() string {
	if rp == nil {
		return "oidc.RelyingParty(nil)"
	}
	return "oidc.RelyingParty{client:" + sprint(rp.config["clientId"]) + " issuer:" + sprint(rp.metadata["issuer"]) + " secrets:" + redacted + "}"
}

func (rp *RelyingParty) GoString() string { return rp.String() }

func (rp *RelyingParty) Format(f fmt.State, _ rune) { writeRedacted(f, rp.String()) }

func (k *dpopKey) String() string {
	if k == nil {
		return "oidc.dpopKey(nil)"
	}
	return "oidc.dpopKey{alg:" + k.alg + " jkt:" + k.jkt + " private:" + redacted + "}"
}

func (k *dpopKey) GoString() string { return k.String() }

func (k *dpopKey) Format(f fmt.State, _ rune) { writeRedacted(f, k.String()) }

func (k *signingKey) String() string { return "oidc.signingKey{" + redacted + "}" }

func (k *signingKey) GoString() string { return k.String() }

func (k *signingKey) Format(f fmt.State, _ rune) { writeRedacted(f, k.String()) }

func (k *decryptionKey) String() string { return "oidc.decryptionKey{" + redacted + "}" }

func (k *decryptionKey) GoString() string { return k.String() }

func (k *decryptionKey) Format(f fmt.State, _ rune) { writeRedacted(f, k.String()) }

func (m *MemorySessionStore) Format(f fmt.State, _ rune) { writeRedacted(f, m.String()) }

func (m *MemoryCacheStore) String() string { return "oidc.MemoryCacheStore{[redacted]}" }

func (m *MemoryCacheStore) GoString() string { return m.String() }

func (m *MemoryCacheStore) Format(f fmt.State, _ rune) { writeRedacted(f, m.String()) }

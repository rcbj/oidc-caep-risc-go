// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The at_hash / c_hash / s_hash table of SPEC.md's addendum, one row per
// algorithm, each computed here from the hash the row names.
func TestHashClaimFollowsThePerAlgorithmTable(t *testing.T) {
	const token = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"
	left := func(sum []byte) string { return B64URLEncode(sum[:len(sum)/2]) }
	s256 := func() string { v := sha256.Sum256([]byte(token)); return left(v[:]) }()
	s384 := func() string { v := sha512.Sum384([]byte(token)); return left(v[:]) }()
	s512 := func() string { v := sha512.Sum512([]byte(token)); return left(v[:]) }()
	shake := left(sha3.SumSHAKE256([]byte(token), 114))
	rows := map[string]string{
		"RS256": s256, "PS256": s256, "ES256": s256, "HS256": s256, "ES256K": s256,
		"RS384": s384, "PS384": s384, "ES384": s384, "HS384": s384,
		"RS512": s512, "PS512": s512, "ES512": s512, "HS512": s512,
		"EdDSA": s512, "Ed25519": s512,
		"ML-DSA-44": s256, "ML-DSA-65": s384, "ML-DSA-87": s512,
		"SLH-DSA-SHA2-128s": s256, "SLH-DSA-SHAKE-128s": s256,
		"ML-DSA-44-ES256": s256, "ML-DSA-65-ES256": s256,
		"ML-DSA-65-ES384": s384, "ML-DSA-87-ES384": s384,
		"ML-DSA-44-Ed25519": s512, "ML-DSA-65-Ed25519": s512,
		"ML-DSA-87-Ed448": shake,
		"something-else":  s256,
	}
	for alg, want := range rows {
		if got := HashClaim(token, alg); got != want {
			t.Errorf("%s: at_hash %s, want %s", alg, got, want)
		}
	}
	if len(mustB64URL(t, rows["ML-DSA-87-Ed448"])) != 57 {
		t.Fatal("ML-DSA-87-Ed448's at_hash is not 57 octets")
	}
	// Every algorithm an ID token may use has a row of its own.
	for alg := range algSpecs {
		if _, ok := idTokenClaimHashes[alg]; !ok {
			t.Errorf("%s has no ID token hash in the table", alg)
		}
		if _, ok := rows[alg]; !ok {
			t.Errorf("%s is not tested", alg)
		}
	}
}

func mustB64URL(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := B64URLDecode(value, "hash")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// An ML-DSA-65 ID token's at_hash is SHA-384 (not SHA-256, as the old rule on
// the name's digits made it): the validator accepts the one and refuses the other.
func TestMLDSA65IDTokenAtHashIsSHA384(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	jwk := map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq", "pub": B64URLEncode(key.PublicKey().Bytes())}
	const access = "an-access-token"
	sign := func(atHash string) string {
		now := time.Now().Unix()
		header := B64URLEncode([]byte(`{"alg":"ML-DSA-65","kid":"pq","typ":"JWT"}`))
		claims, _ := json.Marshal(map[string]any{"iss": "https://op", "sub": "s", "aud": "client", "exp": now + 60, "iat": now, "at_hash": atHash})
		body := B64URLEncode(claims)
		signature, err := key.Sign(nil, []byte(header+"."+body), &mldsa.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return header + "." + body + "." + B64URLEncode(signature)
	}
	checks := tokenChecks{Issuer: "https://op", ClientID: "client", Algorithms: []string{"ML-DSA-65"}, JWKS: []map[string]any{jwk}, RequireTyp: true, AccessToken: access, RequireAtHash: true}
	v384 := sha512.Sum384([]byte(access))
	if _, err := ValidateIDToken(sign(B64URLEncode(v384[:24])), checks); err != nil {
		t.Fatalf("a SHA-384 at_hash was refused: %v", err)
	}
	v256 := sha256.Sum256([]byte(access))
	if _, err := ValidateIDToken(sign(B64URLEncode(v256[:16])), checks); err == nil || !strings.Contains(err.Error(), "at_hash") {
		t.Fatalf("a SHA-256 at_hash was accepted: %v", err)
	}
}

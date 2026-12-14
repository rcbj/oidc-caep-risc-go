// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type jweVector struct {
	file       string
	Alg        string            `json:"alg"`
	Enc        string            `json:"enc"`
	JWE        string            `json:"jwe"`
	Plaintext  string            `json:"plaintext"`
	Expect     string            `json:"expect"`
	ByMode     map[string]string `json:"expect_by_mode"`
	PrivateJWK map[string]any    `json:"recipient_private_jwk"`
	PublicJWK  map[string]any    `json:"recipient_public_jwk"`
	ASKey      map[string]any    `json:"as_signing_jwk"`
}

func loadJWEVectors(t *testing.T) []jweVector {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "outbound", "jwe", "*.json"))
	if err != nil || len(files) < 130 {
		t.Fatalf("only %d JWE vectors were found (%v)", len(files), err)
	}
	var out []jweVector
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var v jweVector
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		v.file = filepath.Base(file)
		out = append(out, v)
	}
	return out
}

func (v jweVector) valid() bool {
	return v.Expect == "decrypts" || v.ByMode["development"] == "decrypts"
}

// TestJWEVectors: every valid iya-sts JWE vector decrypts to its plaintext
// (CBC with allowCbcJwe on, and refused with it off); every wrong-key twin
// fails with the one decryption error; and every alg and enc this client
// accepts has a passing vector.
func TestJWEVectors(t *testing.T) {
	passedAlg := map[string]bool{}
	passedEnc := map[string]bool{}
	for _, v := range loadJWEVectors(t) {
		t.Run(v.file, func(t *testing.T) {
			key, err := newDecryptionKey(v.PrivateJWK)
			if err != nil {
				t.Fatalf("the vector's key is refused: %v", err)
			}
			plaintext, header, err := decryptJWE(v.JWE, []*decryptionKey{key}, jweOptions{AllowCBC: true})
			if !v.valid() {
				if !errors.Is(err, errJWEDecrypt) {
					t.Fatalf("a wrong-key JWE gave %v, not the uniform decryption error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("decrypt: %v", err)
			}
			if string(plaintext) != v.Plaintext {
				t.Fatalf("the plaintext differs")
			}
			if strings.Contains(v.Enc, "CBC") {
				if _, _, err := decryptJWE(v.JWE, []*decryptionKey{key}, jweOptions{}); err == nil || !strings.Contains(err.Error(), "allowCbcJwe") {
					t.Fatalf("CBC decrypted without allowCbcJwe: %v", err)
				}
			}
			passedAlg[v.Alg] = true
			if enc, _ := header["enc"].(string); enc != "" {
				passedEnc[enc] = true
			}
		})
	}
	for _, alg := range JWEKeyManagementAlgs {
		if !passedAlg[alg] {
			t.Errorf("%s is accepted for decryption but has no passing vector", alg)
		}
	}
	for _, enc := range jweContentEncs {
		if !passedEnc[enc] {
			t.Errorf("enc %s is accepted for decryption but has no passing vector", enc)
		}
	}
}

func nestedVector(t *testing.T) jweVector {
	for _, v := range loadJWEVectors(t) {
		if v.file == "HPKE-10-KE__A256GCM--nested-id-token.json" {
			return v
		}
	}
	t.Fatal("no nested vector")
	return jweVector{}
}

func encryptingRP(t *testing.T, config map[string]any, jwks ...map[string]any) *RelyingParty {
	t.Helper()
	if config == nil {
		config = map[string]any{}
	}
	list := []any{}
	for _, jwk := range jwks {
		list = append(list, jwk)
	}
	config["encryptionKeys"] = list
	keys, err := decryptionKeysFor(config)
	if err != nil {
		t.Fatal(err)
	}
	return &RelyingParty{config: config, decryption: keys}
}

// TestNestedIDTokenDecryptsThenVerifies: the X-Wing-encrypted ML-DSA-65 ID
// Token opens through the relying party's path and its inner JWS verifies
// with the provider's key; the wrong key, a registered alg or enc that
// differs, and a JWE whose plaintext is not a JWS are refused.
func TestNestedIDTokenDecryptsThenVerifies(t *testing.T) {
	v := nestedVector(t)
	rp := encryptingRP(t, nil, v.PrivateJWK)
	inner, err := rp.openNested(v.JWE, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyCompactJWS(inner, []map[string]any{v.ASKey}); err != nil {
		t.Fatalf("the inner ID Token does not verify: %v", err)
	}
	other, _ := GenerateEncryptionKey("HPKE-10-KE", "other")
	if _, err := encryptingRP(t, nil, other).openNested(v.JWE, false); err == nil {
		t.Fatal("the nested ID Token opened with the wrong key")
	}
	pinned := encryptingRP(t, map[string]any{"idTokenEncryptedResponseAlg": "ML-KEM-768"}, v.PrivateJWK)
	if _, err := pinned.openNested(v.JWE, false); err == nil {
		t.Fatal("an alg other than the registered one was accepted")
	}
	for _, plain := range loadJWEVectors(t) {
		if plain.file == "HPKE-10-KE__A256GCM.json" {
			_, err := encryptingRP(t, nil, plain.PrivateJWK).openNested(plain.JWE, false)
			if err == nil || !strings.Contains(err.Error(), "signed JWT") {
				t.Fatalf("an unsigned inner token was accepted: %v", err)
			}
		}
	}
	if _, err := (&RelyingParty{config: map[string]any{}}).openNested(v.JWE, false); err == nil || !strings.Contains(err.Error(), "encryptionKeys") {
		t.Fatalf("a JWE without encryption keys: %v", err)
	}
}

// TestGenerateEncryptionKeys: a key made for every alg loads, publishes no
// private member, and fits its alg.
func TestGenerateEncryptionKeys(t *testing.T) {
	for _, alg := range JWEKeyManagementAlgs {
		jwk, err := GenerateEncryptionKey(alg, "k-"+alg)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		key, err := newDecryptionKey(jwk)
		if err != nil || !key.fits(alg) {
			t.Fatalf("%s: the generated key does not fit: %v", alg, err)
		}
		public := publicEncryptionJWK(jwk)
		for _, name := range []string{"d", "p", "q", "priv"} {
			if _, ok := public[name]; ok {
				t.Fatalf("%s: the public JWK carries %s", alg, name)
			}
		}
		if public["use"] != "enc" || public["kid"] != "k-"+alg {
			t.Fatalf("%s: %v", alg, public)
		}
	}
}

// TestEncryptionKeyRefusals: an RSA decryption key under 2048 bits, an AKP
// key without alg, and a key whose use is sig are refused.
func TestEncryptionKeyRefusals(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	b := base64.RawURLEncoding.EncodeToString
	jwk := map[string]any{"kty": "RSA", "kid": "s", "n": b(small.N.Bytes()), "e": "AQAB", "d": b(small.D.Bytes()),
		"p": b(small.Primes[0].Bytes()), "q": b(small.Primes[1].Bytes())}
	if _, err := newDecryptionKey(jwk); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Fatalf("an RSA-1024 decryption key: %v", err)
	}
	if _, err := newDecryptionKey(map[string]any{"kty": "AKP", "kid": "a", "priv": "AAAA"}); err == nil {
		t.Fatal("an AKP key without alg loaded")
	}
	if _, err := newDecryptionKey(map[string]any{"kty": "EC", "crv": "P-256", "use": "sig", "kid": "x"}); err == nil {
		t.Fatal("a use:sig key loaded as an encryption key")
	}
}

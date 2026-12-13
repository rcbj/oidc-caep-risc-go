// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// signingCases are every algorithm the library signs with, with the key that
// signs it (EdDSA on both curves).
var signingCases = []struct{ name, alg, keyAlg string }{
	{"RS256", "RS256", "RS256"}, {"RS384", "RS384", "RS256"}, {"RS512", "RS512", "RS256"},
	{"PS256", "PS256", "RS256"}, {"PS384", "PS384", "RS256"}, {"PS512", "PS512", "RS256"},
	{"ES256", "ES256", "ES256"}, {"ES384", "ES384", "ES384"}, {"ES512", "ES512", "ES512"},
	{"ES256K", "ES256K", "ES256K"},
	{"EdDSA-Ed25519", "EdDSA", "EdDSA/Ed25519"}, {"EdDSA-Ed448", "EdDSA", "EdDSA/Ed448"},
	{"ML-DSA-44", "ML-DSA-44", "ML-DSA-44"}, {"ML-DSA-65", "ML-DSA-65", "ML-DSA-65"}, {"ML-DSA-87", "ML-DSA-87", "ML-DSA-87"},
	{"SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s"}, {"SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128s"},
	{"ML-DSA-44-ES256", "ML-DSA-44-ES256", "ML-DSA-44-ES256"}, {"ML-DSA-65-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES256"},
	{"ML-DSA-65-ES384", "ML-DSA-65-ES384", "ML-DSA-65-ES384"}, {"ML-DSA-87-ES384", "ML-DSA-87-ES384", "ML-DSA-87-ES384"},
	{"ML-DSA-44-Ed25519", "ML-DSA-44-Ed25519", "ML-DSA-44-Ed25519"}, {"ML-DSA-65-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-65-Ed25519"},
	{"ML-DSA-87-Ed448", "ML-DSA-87-Ed448", "ML-DSA-87-Ed448"},
}

var testKeyCache = map[string]*signingKey{}

func testSigningKey(t *testing.T, keyAlg string) *signingKey {
	t.Helper()
	if key, ok := testKeyCache[keyAlg]; ok {
		return key
	}
	key, err := generateSigningKey(keyAlg)
	if err != nil {
		t.Fatalf("generate %s: %v", keyAlg, err)
	}
	testKeyCache[keyAlg] = key
	return key
}

func publicJWKAny(key *signingKey, alg string) map[string]any {
	jwk := map[string]any{}
	for name, value := range key.publicJWK() {
		jwk[name] = value
	}
	jwk["alg"] = alg
	return jwk
}

// TestSignVerifyEveryOfferedAlgorithm signs with every algorithm the library
// offers and verifies the signature with the library's own verifier; the
// key survives PEM (PKCS #8) and JWK round trips; a corrupted signature fails.
func TestSignVerifyEveryOfferedAlgorithm(t *testing.T) {
	passed := map[string]bool{}
	for _, tc := range signingCases {
		t.Run(tc.name, func(t *testing.T) {
			key := testSigningKey(t, tc.keyAlg)
			msg := []byte("eyJhbGciOiJ0ZXN0In0.eyJzdWIiOiJ0ZXN0In0")
			pemText, err := key.privatePEM()
			if err != nil {
				t.Fatal(err)
			}
			fromPEM, err := parseSigningKey(pemText)
			if err != nil {
				t.Fatalf("PEM round trip: %v", err)
			}
			jwkText, _ := json.Marshal(key.privateJWK())
			fromJWK, err := parseSigningKey(string(jwkText))
			if err != nil {
				t.Fatalf("JWK round trip: %v", err)
			}
			for _, signer := range []*signingKey{key, fromPEM, fromJWK} {
				if signer.thumbprint() != key.thumbprint() {
					t.Fatalf("round trip changed the key")
				}
				sig, err := signer.sign(tc.alg, msg)
				if err != nil {
					t.Fatalf("sign: %v", err)
				}
				if !verifyWithJWK(t, publicJWKAny(key, tc.alg), tc.alg, msg, sig) {
					t.Fatalf("the library's verifier refused its own %s signature", tc.alg)
				}
				bad := append([]byte(nil), sig...)
				bad[len(bad)/3] ^= 0x01
				if verifyWithJWK(t, publicJWKAny(key, tc.alg), tc.alg, msg, bad) {
					t.Fatalf("a corrupted %s signature verified", tc.alg)
				}
			}
			passed[tc.alg] = true
		})
	}
	for _, alg := range offeredSigningAlgs {
		if !passed[alg] {
			t.Errorf("%s is offered for signing but has no passing sign+verify test", alg)
		}
	}
}

func readTestKey(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "signing-keys", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestOpenSSLKeysLoad: keys made by OpenSSL 3.5 load, sign the algorithm
// their type names, and verify.
func TestOpenSSLKeysLoad(t *testing.T) {
	for file, alg := range map[string]string{
		"ML-DSA-44.pem": "ML-DSA-44", "ML-DSA-65.pem": "ML-DSA-65", "ML-DSA-87.pem": "ML-DSA-87",
		"ML-DSA-65-seed.pem": "ML-DSA-65", "SLH-DSA-SHA2-128s.pem": "SLH-DSA-SHA2-128s",
		"SLH-DSA-SHAKE-128s.pem": "SLH-DSA-SHAKE-128s", "ED448.pem": "EdDSA", "ED25519.pem": "EdDSA",
		"secp256k1.pem": "ES256K", "secp256k1-sec1.pem": "ES256K",
	} {
		key, err := parseSigningKey(readTestKey(t, file))
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if key.defaultAlg() != alg {
			t.Fatalf("%s signs %s, want %s", file, key.defaultAlg(), alg)
		}
		sig, err := key.sign(alg, []byte("m"))
		if err != nil || !verifyWithJWK(t, publicJWKAny(key, alg), alg, []byte("m"), sig) {
			t.Fatalf("%s: sign/verify failed: %v", file, err)
		}
	}
}

// TestRefusedSigningKeys: RSA under 2048 bits, curves other than P-256,
// P-384, P-521 and secp256k1 (by OID, so brainpoolP256r1 is not taken for
// P-256), and X25519/X448 keys are refused when the key is loaded.
func TestRefusedSigningKeys(t *testing.T) {
	for file, want := range map[string]string{
		"rsa1024.pem":         "at least 2048",
		"brainpoolP256r1.pem": "1.3.36.3.3.2.8.1.1.7",
		"P-224.pem":           "1.3.132.0.33",
		"X25519.pem":          "cannot sign",
		"X448.pem":            "cannot sign",
	} {
		_, err := parseSigningKey(readTestKey(t, file))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: want an error naming %q, got %v", file, want, err)
		}
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := parseSigningKey(string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(small)}))); err == nil {
		t.Fatal("a PKCS #1 RSA-1024 key loaded")
	}
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(x)
	if _, err := parseSigningKey(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))); err == nil {
		t.Fatal("an X25519 key loaded as a signing key")
	}
	if _, err := signingKeyFromJWK(map[string]any{"kty": "OKP", "crv": "X25519", "d": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}); err == nil {
		t.Fatal("an X25519 JWK loaded as a signing key")
	}
	if _, err := signingKeyFromJWK(map[string]any{"kty": "AKP", "priv": "AAAA"}); err == nil || !strings.Contains(err.Error(), "alg") {
		t.Fatalf("an AKP key without alg: %v", err)
	}
}

// TestSecp256k1IsNotP256: a secp256k1 key is named by its OID and signs
// ES256K with crv secp256k1, never ES256.
func TestSecp256k1IsNotP256(t *testing.T) {
	key, err := parseSigningKey(readTestKey(t, "secp256k1.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if key.publicJWK()["crv"] != "secp256k1" || key.fits("ES256") {
		t.Fatalf("secp256k1 key described as %v / %v", key.publicJWK(), key.algorithms())
	}
}

// TestChooseAlg: an RSA key reaches every RS*/PS* algorithm through the alg
// option; an alg the key cannot sign, or that the server does not list, is
// refused.
func TestChooseAlg(t *testing.T) {
	rsaKey := testSigningKey(t, "RS256")
	for _, alg := range []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"} {
		if got, err := rsaKey.chooseAlg(alg, nil); err != nil || got != alg {
			t.Fatalf("RSA %s: %s %v", alg, got, err)
		}
	}
	if got, _ := rsaKey.chooseAlg("", nil); got != "RS256" {
		t.Fatalf("RSA default %s", got)
	}
	if got, _ := rsaKey.chooseAlg("", []string{"PS256", "ES256"}); got != "PS256" {
		t.Fatalf("RSA default with a server list: %s", got)
	}
	if _, err := rsaKey.chooseAlg("ES256", nil); err == nil {
		t.Fatal("an RSA key accepted ES256")
	}
	if _, err := rsaKey.chooseAlg("PS384", []string{"RS256"}); err == nil {
		t.Fatal("an alg the server does not list was accepted")
	}
	mldsaKey := testSigningKey(t, "ML-DSA-65")
	if _, err := mldsaKey.chooseAlg("ML-DSA-44", nil); err == nil {
		t.Fatal("an ML-DSA-65 key accepted ML-DSA-44")
	}
}

// TestCompositeIsSevenEncoding: the ECDSA composites publish the -07 form
// (0x04 || x || y) and sign a DER ECDSA half.
func TestCompositeIsSevenEncoding(t *testing.T) {
	key := testSigningKey(t, "ML-DSA-44-ES256")
	if len(key.akp.pub) != 1312+65 || key.akp.pub[1312] != 0x04 {
		t.Fatalf("pub is %d octets", len(key.akp.pub))
	}
	sig, err := key.sign("ML-DSA-44-ES256", []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	var der struct{ R, S asn1.RawValue }
	if _, err := asn1.Unmarshal(sig[2420:], &der); err != nil {
		t.Fatalf("the ECDSA half is not DER: %v", err)
	}
}

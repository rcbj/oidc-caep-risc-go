// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The interop vectors in testdata/sig-interop were signed by iya-sts (see the
// README there). Each one goes through the Security Event Token receiver
// (VerifyCompactJWS) and the ID token validator's signature check.

type jwsVector struct {
	file      string
	Alg       string `json:"alg"`
	Variant   string `json:"variant"`
	Token     string `json:"token"`
	Expect    string `json:"expect"`
	Payload   map[string]any
	JWKS      struct{ Keys []map[string]any } `json:"jwks"`
	Composite *struct {
		Label    string `json:"label"`
		MHex     string `json:"message_representative_hex"`
		MLDSA    string `json:"ml_dsa"`
		Prehash  string `json:"prehash"`
		Trad     string `json:"traditional"`
		SplitSig any    `json:"signature_split"`
	} `json:"composite"`
}

func loadJWSVectors(t *testing.T) []jwsVector {
	t.Helper()
	dir := filepath.Join("testdata", "sig-interop")
	raw, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		Vectors []struct {
			File string `json:"file"`
			Kind string `json:"kind"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}
	var out []jwsVector
	for _, entry := range index.Vectors {
		if entry.Kind != "jws" {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(entry.File)))
		if err != nil {
			t.Fatal(err)
		}
		var v jwsVector
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatalf("%s: %v", entry.File, err)
		}
		v.file = entry.File
		out = append(out, v)
	}
	if len(out) < 100 {
		t.Fatalf("only %d JWS vectors were found", len(out))
	}
	return out
}

func onList(list []string, alg string) bool {
	for _, item := range list {
		if item == alg {
			return true
		}
	}
	return false
}

func vectorSecret(v jwsVector) string {
	raw, _ := B64URLDecode(sprint(v.JWKS.Keys[0]["k"]), "k")
	return string(raw)
}

func TestInteropVectorsThroughTheSETReceiver(t *testing.T) {
	for _, v := range loadJWSVectors(t) {
		t.Run(v.file, func(t *testing.T) {
			_, payload, err := VerifyCompactJWS(v.Token, v.JWKS.Keys)
			switch {
			case !onList(SupportedJWSAlgs, v.Alg):
				// HMAC: a Security Event Token is never verified with a shared secret.
				if err == nil || !strings.Contains(err.Error(), "which this receiver does not verify") {
					t.Fatalf("%s should be refused as an algorithm, got %v", v.Alg, err)
				}
			case v.Expect == "valid":
				if err != nil {
					t.Fatalf("a valid %s vector was refused: %v", v.Alg, err)
				}
				if payload["jti"] != v.Payload["jti"] {
					t.Fatalf("payload jti %v, want %v", payload["jti"], v.Payload["jti"])
				}
			default:
				if err == nil {
					t.Fatalf("an invalid %s vector verified", v.Alg)
				}
				if !strings.Contains(err.Error(), "does not verify against the transmitter's keys") {
					t.Fatalf("an invalid %s vector failed with %v, not the signature error", v.Alg, err)
				}
			}
		})
	}
}

func TestInteropVectorsThroughTheIDTokenSignatureCheck(t *testing.T) {
	for _, v := range loadJWSVectors(t) {
		t.Run(v.file, func(t *testing.T) {
			if !onList(AsymmetricJWSAlgs, v.Alg) && !strings.HasPrefix(v.Alg, "HS") {
				t.Fatalf("%s is neither asymmetric nor HMAC", v.Alg)
			}
			secret := ""
			if strings.HasPrefix(v.Alg, "HS") {
				secret = vectorSecret(v)
			}
			ok, err := signatureOK(v.Token, v.Alg, v.JWKS.Keys, secret)
			if err != nil {
				t.Fatalf("%s: %v", v.Alg, err)
			}
			if ok != (v.Expect == "valid") {
				t.Fatalf("%s %s: verified=%v", v.Alg, v.Expect, ok)
			}
		})
	}
}

func TestEveryListedJWSAlgorithmHasAPassingVector(t *testing.T) {
	vectors := loadJWSVectors(t)
	viaSET := map[string]bool{}
	viaIDToken := map[string]bool{}
	for _, v := range vectors {
		if v.Expect != "valid" {
			continue
		}
		if _, _, err := VerifyCompactJWS(v.Token, v.JWKS.Keys); err == nil {
			viaSET[v.Alg+"/"+v.Variant] = true
			viaSET[v.Alg] = true
		}
		secret := ""
		if strings.HasPrefix(v.Alg, "HS") {
			secret = vectorSecret(v)
		}
		if ok, _ := signatureOK(v.Token, v.Alg, v.JWKS.Keys, secret); ok {
			viaIDToken[v.Alg] = true
		}
	}
	// iya-sts never signs a JWS with the RFC 9864 name Ed25519; prove it here.
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	header := B64URLEncode([]byte(`{"alg":"Ed25519","kid":"fs"}`))
	body := B64URLEncode([]byte(`{"jti":"fully-specified"}`))
	token := header + "." + body + "." + B64URLEncode(ed25519.Sign(private, []byte(header+"."+body)))
	jwk := map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": "fs", "x": B64URLEncode(public)}
	if _, _, err := VerifyCompactJWS(token, []map[string]any{jwk}); err == nil {
		viaSET["Ed25519"] = true
	}
	if ok, _ := signatureOK(token, "Ed25519", []map[string]any{jwk}, ""); ok {
		viaIDToken["Ed25519"] = true
	}
	for _, alg := range SupportedJWSAlgs {
		if !viaSET[alg] {
			t.Errorf("%s is on SupportedJWSAlgs but no vector for it verifies as a SET", alg)
		}
	}
	for _, alg := range AsymmetricJWSAlgs {
		if !viaIDToken[alg] {
			t.Errorf("%s is on AsymmetricJWSAlgs but no vector for it verifies as an ID token", alg)
		}
	}
	// Every algorithm the ID token allow-list may name (algSpecs) verifies.
	for alg := range algSpecs {
		if !viaIDToken[alg] {
			t.Errorf("%s can be configured for ID tokens but no vector for it verifies", alg)
		}
	}
	for _, variant := range []string{"EdDSA/ed25519", "EdDSA/ed448"} {
		if !viaSET[variant] {
			t.Errorf("%s does not verify", variant)
		}
	}
}

// A post-quantum ID token passes the whole validator, claims and all.
func TestAnMLDSAIDTokenValidates(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	header := B64URLEncode([]byte(`{"alg":"ML-DSA-65","kid":"pq","typ":"JWT"}`))
	claims, _ := json.Marshal(map[string]any{"iss": "https://op", "sub": "s", "aud": "client", "exp": now + 60, "iat": now})
	body := B64URLEncode(claims)
	signature, err := key.Sign(nil, []byte(header+"."+body), &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	jwk := map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq", "pub": B64URLEncode(key.PublicKey().Bytes())}
	checks := tokenChecks{Issuer: "https://op", ClientID: "client", Algorithms: []string{"ML-DSA-65"}, JWKS: []map[string]any{jwk}, RequireTyp: true}
	token := header + "." + body + "." + B64URLEncode(signature)
	payload, err := ValidateIDToken(token, checks)
	if err != nil {
		t.Fatal(err)
	}
	if payload["sub"] != "s" {
		t.Fatalf("sub %v", payload["sub"])
	}
	signature[10] ^= 1
	if _, err := ValidateIDToken(header+"."+body+"."+B64URLEncode(signature), checks); err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("a corrupted ML-DSA ID token: %v", err)
	}
	if _, err := AllowedIDTokenAlgorithms([]string{"ML-DSA-65", "ES256K"}, "", []string{"ML-DSA-65", "ES256K"}); err != nil {
		t.Fatal(err)
	}
}

func TestCompositeMessageRepresentativeMatchesVectors(t *testing.T) {
	count := 0
	for _, v := range loadJWSVectors(t) {
		if v.Composite == nil || v.Composite.MHex == "" {
			continue
		}
		parts := strings.Split(v.Token, ".")
		got := hex.EncodeToString(compositeMessageFor(v.Alg, []byte(parts[0]+"."+parts[1])))
		if got != strings.ToLower(v.Composite.MHex) {
			t.Errorf("%s: M' differs from the vector's", v.file)
		}
		count++
	}
	if count < 7 {
		t.Fatalf("only %d composite vectors carry M'", count)
	}
}

func vectorByFile(t *testing.T, name string) jwsVector {
	t.Helper()
	for _, v := range loadJWSVectors(t) {
		if v.file == "jws/"+name {
			return v
		}
	}
	t.Fatalf("no vector %s", name)
	return jwsVector{}
}

func cloneKey(key map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range key {
		out[k] = v
	}
	return out
}

func TestTheKeyMustFitTheAlgorithm(t *testing.T) {
	// An AKP key bound to another algorithm is not used.
	v := vectorByFile(t, "ML-DSA-44.json")
	key := cloneKey(v.JWKS.Keys[0])
	key["alg"] = "ML-DSA-65"
	if _, _, err := VerifyCompactJWS(v.Token, []map[string]any{key}); err == nil || !strings.Contains(err.Error(), "no AKP signing key") {
		t.Fatalf("an ML-DSA-65 key verified an ML-DSA-44 token: %v", err)
	}
	// An AKP key without alg is not used either (RFC 9964 requires it).
	delete(key, "alg")
	if _, _, err := VerifyCompactJWS(v.Token, []map[string]any{key}); err == nil {
		t.Fatal("an AKP key without alg was used")
	}
	// EdDSA runs the curve the key names: an Ed448 key labelled Ed25519 fails.
	v = vectorByFile(t, "EdDSA-ed448.json")
	key = cloneKey(v.JWKS.Keys[0])
	key["crv"] = "Ed25519"
	if _, _, err := VerifyCompactJWS(v.Token, []map[string]any{key}); err == nil {
		t.Fatal("an Ed448 key labelled Ed25519 verified")
	}
	// The fully specified Ed25519 name never runs Ed448.
	v = vectorByFile(t, "EdDSA-ed448.json")
	key = cloneKey(v.JWKS.Keys[0])
	delete(key, "alg")
	if VerifySignature(mustKey(t, key), "Ed25519", []byte("x"), make([]byte, 114)) {
		t.Fatal("Ed25519 ran on an Ed448 key")
	}
	// ES256K needs a secp256k1 key, and ES256 a P-256 one.
	v = vectorByFile(t, "ES256K.json")
	key = cloneKey(v.JWKS.Keys[0])
	key["crv"] = "P-256"
	if _, _, err := VerifyCompactJWS(v.Token, []map[string]any{key}); err == nil {
		t.Fatal("an ES256K token verified with a key labelled P-256")
	}
}

func mustKey(t *testing.T, jwk map[string]any) any {
	t.Helper()
	key, err := PublicKeyFromJWK(jwk)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// RFC 7518 section 3.2: an HMAC key must be at least the hash's output. A client
// secret one octet short is refused before any MAC is computed; one exactly long
// enough verifies, through the whole ID token validator.
func TestHMACIDTokenNeedsASecretAsLongAsTheHash(t *testing.T) {
	now := time.Now().Unix()
	claims, _ := json.Marshal(map[string]any{"iss": "https://op", "sub": "s", "aud": "client", "exp": now + 60, "iat": now})
	body := B64URLEncode(claims)
	for alg, size := range map[string]int{"HS256": 32, "HS384": 48, "HS512": 64} {
		t.Run(alg, func(t *testing.T) {
			sign := func(secret string) string {
				header := B64URLEncode([]byte(`{"alg":"` + alg + `","typ":"JWT"}`))
				signature, err := SignJWS([]byte(secret), alg, []byte(header+"."+body))
				if err != nil {
					t.Fatal(err)
				}
				return header + "." + body + "." + B64URLEncode(signature)
			}
			exact := strings.Repeat("k", size)
			checks := tokenChecks{Issuer: "https://op", ClientID: "client", Algorithms: []string{alg}, ClientSecret: exact, RequireTyp: true}
			if _, err := ValidateIDToken(sign(exact), checks); err != nil {
				t.Fatalf("a %d-octet secret was refused: %v", size, err)
			}
			short := exact[:size-1]
			checks.ClientSecret = short
			_, err := ValidateIDToken(sign(short), checks)
			want := fmt.Sprintf("the client secret is %d octets; %s needs at least %d (RFC 7518 section 3.2)", size-1, alg, size)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("a %d-octet secret: %v", size-1, err)
			}
			if oe, ok := err.(*OidcError); !ok || oe.Code != "signature" {
				t.Fatalf("not the ID token signature error: %#v", err)
			}
			// Octets, not characters: 16 two-octet characters are 32 octets.
			if alg == "HS256" {
				wide := strings.Repeat("é", 16)
				checks.ClientSecret = wide
				if _, err := ValidateIDToken(sign(wide), checks); err != nil {
					t.Fatalf("a 32-octet UTF-8 secret was refused: %v", err)
				}
			}
		})
	}
}

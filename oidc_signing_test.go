// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const harnessIssuer = "https://as.example.test"

func expectAccepted(artifact map[string]any, alg string) {
	if alg == "ES256K" {
		// Product mode accepts ES256K only where the realm lists it
		// (OUTBOUND_SPEC.md section 2, rule 4).
		artifact["expect_by_mode"] = map[string]string{"development": "accepted", "product": "refused"}
		return
	}
	artifact["expect"] = "accepted"
}

func decodeSegment(t *testing.T, segment string) map[string]any {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestClientAssertionEveryAlgorithm signs a private_key_jwt assertion with
// every algorithm and verifies it with the library's verifier.
func TestClientAssertionEveryAlgorithm(t *testing.T) {
	for _, tc := range signingCases {
		t.Run(tc.name, func(t *testing.T) {
			key := testSigningKey(t, tc.keyAlg)
			config := map[string]any{"tokenEndpointAuthMethod": "private_key_jwt", "clientId": "outbound-client", "privateKeyAlg": tc.alg}
			body, headers := map[string]string{}, map[string]string{}
			if err := ApplyClientAuth(config, key, body, headers, harnessIssuer); err != nil {
				t.Fatal(err)
			}
			assertion := body["client_assertion"]
			parts := strings.Split(assertion, ".")
			if decodeSegment(t, parts[0])["alg"] != tc.alg {
				t.Fatalf("header alg %v", decodeSegment(t, parts[0])["alg"])
			}
			jwk := publicJWKAny(key, tc.alg)
			jwk["kid"], jwk["use"] = "client-sig", "sig"
			if _, _, err := VerifyCompactJWS(assertion, []map[string]any{jwk}); err != nil {
				t.Fatalf("the library's verifier refused its own %s assertion: %v", tc.alg, err)
			}
			artifact := map[string]any{
				"kind": "client_assertion", "alg": tc.alg, "method": "private_key_jwt",
				"description": "oidc-caep-risc-go private_key_jwt " + tc.name,
				"client_id":   "outbound-client", "client_jwks": map[string]any{"keys": []any{jwk}},
				"audiences": []string{harnessIssuer, harnessIssuer + "/oauth2/token"}, "assertion": assertion,
			}
			expectAccepted(artifact, tc.alg)
			writeArtifact(t, "client-assertion--"+tc.name, artifact)
		})
	}
}

// TestDPoPEveryAlgorithm makes a DPoP proof with every algorithm (Ed448 is
// refused, rcbj/iya-sts#2708) and verifies it against its own jwk.
func TestDPoPEveryAlgorithm(t *testing.T) {
	for _, tc := range signingCases {
		t.Run(tc.name, func(t *testing.T) {
			pemText, err := testSigningKey(t, tc.keyAlg).privatePEM()
			if err != nil {
				t.Fatal(err)
			}
			key, err := newDPoPKey(pemText, tc.alg, nil)
			if tc.keyAlg == "EdDSA/Ed448" {
				if err == nil || !strings.Contains(err.Error(), "rcbj/iya-sts#2708") {
					t.Fatalf("an Ed448 DPoP key: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, token := range []string{"", "an-access-token"} {
				proof, err := key.proof("POST", harnessIssuer+"/oauth2/token", "", token)
				if err != nil {
					t.Fatal(err)
				}
				parts := strings.Split(proof, ".")
				header := decodeSegment(t, parts[0])
				jwk, _ := header["jwk"].(map[string]any)
				if header["typ"] != "dpop+jwt" || header["alg"] != tc.alg || jwk == nil {
					t.Fatalf("header %v", header)
				}
				for _, private := range []string{"d", "priv", "p", "q"} {
					if _, ok := jwk[private]; ok {
						t.Fatalf("the proof's jwk carries %s", private)
					}
				}
				sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
				if !verifyWithJWK(t, jwk, tc.alg, []byte(parts[0]+"."+parts[1]), sig) {
					t.Fatalf("the %s proof does not verify against its jwk", tc.alg)
				}
				artifact := map[string]any{"kind": "dpop", "alg": tc.alg, "description": "oidc-caep-risc-go DPoP " + tc.name,
					"htm": "POST", "htu": harnessIssuer + "/oauth2/token", "proof": proof}
				name := "dpop--" + tc.name
				if token != "" {
					artifact["access_token"] = token
					name += "--ath"
				}
				expectAccepted(artifact, tc.alg)
				writeArtifact(t, name, artifact)
			}
		})
	}
}

// TestDPoPFollowsTheProvider: the DPoP algorithm must be one the provider
// lists; under auto an unlisted one sends no proofs, under always it fails.
func TestDPoPFollowsTheProvider(t *testing.T) {
	pemText, _ := testSigningKey(t, "ML-DSA-65").privatePEM()
	listed := map[string]any{"dpop_signing_alg_values_supported": []any{"ES256", "ML-DSA-65"}}
	unlisted := map[string]any{"dpop_signing_alg_values_supported": []any{"ES256"}}
	key, err := dpopFor(map[string]any{"dpop": "auto", "dpopKey": pemText}, listed)
	if err != nil || key == nil || key.alg != "ML-DSA-65" {
		t.Fatalf("listed: %v %v", key, err)
	}
	if _, err := dpopFor(map[string]any{"dpop": "auto", "dpopKey": pemText}, unlisted); err == nil || !strings.Contains(err.Error(), "ML-DSA-65") {
		t.Fatalf("auto, a configured key the provider does not list: %v", err)
	}
	if key, err := dpopFor(map[string]any{"dpop": "auto"}, map[string]any{"dpop_signing_alg_values_supported": []any{"PS256"}}); err != nil || key != nil {
		t.Fatalf("auto, the generated ES256 key unlisted: %v %v", key, err)
	}
	if _, err := dpopFor(map[string]any{"dpop": "always", "dpopKey": pemText}, unlisted); err == nil {
		t.Fatal("always, unlisted: no error")
	}
	if _, err := dpopFor(map[string]any{"dpop": "auto", "dpopKey": pemText, "dpopAlg": "ES256"}, listed); err == nil {
		t.Fatal("dpopAlg ES256 with an ML-DSA-65 key was accepted")
	}
	generated, err := dpopFor(map[string]any{"dpop": "auto"}, listed)
	if err != nil || generated == nil || generated.alg != "ES256" {
		t.Fatalf("generated: %v %v", generated, err)
	}
}

// TestPrivateKeyAlgFollowsKeyAndProvider: privateKeyAlg must fit the key and
// the provider's token_endpoint_auth_signing_alg_values_supported; without it
// the key decides; RSA-1024 and brainpool keys are refused.
func TestPrivateKeyAlgFollowsKeyAndProvider(t *testing.T) {
	rsaPEM, _ := testSigningKey(t, "RS256").privatePEM()
	if _, err := loadSigningKey(rsaPEM, "PS384", []string{"PS384"}, "privateKey"); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSigningKey(rsaPEM, "PS384", []string{"RS256"}, "privateKey"); err == nil {
		t.Fatal("an alg the provider does not list was accepted")
	}
	if _, err := loadSigningKey(rsaPEM, "ES256", nil, "privateKey"); err == nil {
		t.Fatal("an RSA key accepted ES256")
	}
	for _, file := range []string{"rsa1024.pem", "brainpoolP256r1.pem", "X25519.pem"} {
		if _, err := LoadPrivateKey(readTestKey(t, file), "RS256"); err == nil {
			t.Fatalf("%s loaded", file)
		}
	}
	ecPEM, _ := testSigningKey(t, "ES384").privatePEM()
	config := map[string]any{"tokenEndpointAuthMethod": "private_key_jwt", "clientId": "c"}
	key, err := loadSigningKey(ecPEM, "", nil, "privateKey")
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]string{}
	if err := ApplyClientAuth(config, key, body, map[string]string{}, harnessIssuer); err != nil {
		t.Fatal(err)
	}
	if alg := decodeSegment(t, strings.Split(body["client_assertion"], ".")[0])["alg"]; alg != "ES384" {
		t.Fatalf("an ES384 key without privateKeyAlg signed %v", alg)
	}
}

// TestAssertionKidFromJWK: a private JWK's kid goes in the assertion header.
func TestAssertionKidFromJWK(t *testing.T) {
	jwk := testSigningKey(t, "ML-DSA-44").privateJWK()
	jwk["kid"] = "client-sig-1"
	raw, _ := json.Marshal(jwk)
	if kid := privateJWKKid(string(raw)); kid != "client-sig-1" {
		t.Fatalf("kid %q", kid)
	}
	key, err := loadSigningKey(string(raw), "", nil, "privateKey")
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]string{}
	config := map[string]any{"tokenEndpointAuthMethod": "private_key_jwt", "clientId": "c", "privateKeyKid": "client-sig-1"}
	if err := ApplyClientAuth(config, key, body, map[string]string{}, harnessIssuer); err != nil {
		t.Fatal(err)
	}
	header := decodeSegment(t, strings.Split(body["client_assertion"], ".")[0])
	if header["kid"] != "client-sig-1" || header["alg"] != "ML-DSA-44" {
		t.Fatalf("header %v", header)
	}
}

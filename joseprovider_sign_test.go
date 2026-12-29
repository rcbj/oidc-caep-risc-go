// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

// Shared, apart from the package line, by the Go auth libraries that sign
// (signkeys.go): saml2-sp-go, oidc-caep-risc-go and gnap-caep-risc-go.

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// Signing with every offered algorithm, the iya ones included, leaves jwx's
// process-wide registries holding only what jwx's core registers.
func TestJOSESigningLeavesTheJWXRegistryAlone(t *testing.T) {
	joseCheckJWXRegistry(t, "before signing")
	for _, tc := range signingCases {
		key, err := generateSigningKey(tc.keyAlg)
		if err != nil {
			t.Fatalf("generate %s: %v", tc.keyAlg, err)
		}
		if _, err := key.sign(tc.alg, []byte("eyJhbGciOiJ0ZXN0In0.e30")); err != nil {
			t.Fatalf("sign %s: %v", tc.alg, err)
		}
	}
	joseCheckJWXRegistry(t, "after signing")
}

// ES256K is signed by decred's constant-time signer: RFC 6979 deterministic
// nonces (the same message signs to the same octets) and a low S, which a
// generic crypto/ecdsa signature on a custom curve gives neither of.
func TestES256KSignsWithDecred(t *testing.T) {
	key, err := generateSigningKey("ES256K")
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("eyJhbGciOiJFUzI1NksifQ.e30")
	one, err := key.sign("ES256K", msg)
	if err != nil {
		t.Fatal(err)
	}
	two, err := key.sign("ES256K", msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(one) != 64 || !bytes.Equal(one, two) {
		t.Fatalf("two ES256K signatures of one message differ (%d octets)", len(one))
	}
	half := new(big.Int).Rsh(secp256k1.S256().N, 1)
	if new(big.Int).SetBytes(one[32:]).Cmp(half) > 0 {
		t.Fatal("the ES256K signature has a high S")
	}
	pub, err := joseSecp256k1Key(map[string]any{
		"x": key.publicJWK()["x"], "y": key.publicJWK()["y"],
	})
	if err != nil {
		t.Fatal(err)
	}
	if !pub.VerifyJOSE("ES256K", msg, one) {
		t.Fatal("the ES256K signature does not verify")
	}
}

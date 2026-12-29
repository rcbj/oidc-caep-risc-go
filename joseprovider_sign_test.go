// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

// Shared, apart from the package line, by the Go auth libraries that sign
// (signkeys.go): saml2-sp-go, oidc-caep-risc-go and gnap-caep-risc-go.

import (
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
)

// Signing with every offered algorithm, the iya ones included, leaves jwx's
// process-wide registry as it was.
func TestJOSESigningLeavesTheJWXRegistryAlone(t *testing.T) {
	before := joseJWXAlgorithms()
	for _, tc := range signingCases {
		key, err := generateSigningKey(tc.keyAlg)
		if err != nil {
			t.Fatalf("generate %s: %v", tc.keyAlg, err)
		}
		if _, err := key.sign(tc.alg, []byte("eyJhbGciOiJ0ZXN0In0.e30")); err != nil {
			t.Fatalf("sign %s: %v", tc.alg, err)
		}
	}
	if after := joseJWXAlgorithms(); after != before {
		t.Fatalf("signing changed jwx's registry:\n%s\n%s", before, after)
	}
	for name, row := range jwsProviders {
		if row.provider != joseIya {
			continue
		}
		if _, ok := jwa.LookupSignatureAlgorithm(name); ok {
			t.Errorf("jwx knows the iya row %s", name)
		}
	}
}

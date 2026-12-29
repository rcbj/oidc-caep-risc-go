// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

// The JWE provider. jweProviders is the one table that says who opens a JWE
// for each key management algorithm:
//
//   - standard: github.com/lestrrat-go/jwx/v4. jwe.Decrypt is called with
//     the algorithm named explicitly (jwe.WithKey), so jwx refuses a header
//     whose alg is any other; it unwraps the content encryption key and
//     decrypts the content (A128GCM, A192GCM, A256GCM, and the A*CBC-HS*
//     ones when the caller allowed them).
//     The classical HPKE key encryption rows (HPKE-0/1/2/3/7-KE) are jwx
//     core's too.
//   - iya: this library's own code (jwe.go): ML-KEM with the KMAC256
//     derivation of draft-ietf-jose-pqc-kem, which no released jwx has,
//     and the other HPKE suites (draft-ietf-jose-hpke-encrypt): the
//     Integrated mode, DHKEM(X448), ML-KEM-512 and the post-quantum and
//     hybrid KEMs. TestJWEHPKEKERowsJWXDoesNotYetOpen fails if jwx core
//     opens every vector of an iya row it has a name for. These are dispatched on
//     the protected header's alg before jwx is called, and jwe.go also
//     decrypts their content.
//
// decryptJWE (jwe.go) keeps the policy above both providers, unchanged: the
// five segments decoded strictly, zip and crit refused, only the algorithms
// in JWEKeyManagementAlgs and jweContentEncs, CBC only with allowCbcJwe, the
// registered alg and enc, the key chosen by kid and its fit for the alg, RSA
// of 2048 bits or more, and every cryptographic failure the one error
// errJWEDecrypt. Moving an iya row to standard is changing its provider
// here once the release its pending text names ships and passes the vectors
// in testdata/outbound/jwe; jweprovider_test.go lists every iya row.

import (
	"crypto/ecdh"
	"strings"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe"
)

const (
	jwePendingMLKEM = "ML-KEM JWE (draft-ietf-jose-pqc-kem, KMAC256 key derivation) in a released, non-experimental jwx module (none at jwx v4.9.0)"
	jwePendingHPKE  = "this suite in a released, non-experimental jwx module (jwx v4.9.0 core has HPKE-0/1/2/3/4/7-KE key encryption only: not the Integrated mode, DHKEM(X448), ML-KEM-512, or the post-quantum and hybrid KEMs, which are in the experimental github.com/jwx-go/hpkepq)"
)

// jweProviders is the only place a JWE provider is chosen, by key
// management algorithm.
var jweProviders = func() map[string]joseRow {
	rows := map[string]joseRow{
		"RSA-OAEP-256":   {joseStandard, ""},
		"ECDH-ES":        {joseStandard, ""},
		"ECDH-ES+A128KW": {joseStandard, ""},
		"ECDH-ES+A192KW": {joseStandard, ""},
		"ECDH-ES+A256KW": {joseStandard, ""},
		// HPKE key encryption in jwx core (draft-ietf-jose-hpke-encrypt):
		// DHKEM(P-256/384/521, X25519); every vector opens through
		// jwe.Decrypt (TestJWEProviderRoutesEveryVector).
		"HPKE-0-KE": {joseStandard, ""},
		"HPKE-1-KE": {joseStandard, ""},
		"HPKE-2-KE": {joseStandard, ""},
		"HPKE-3-KE": {joseStandard, ""},
		"HPKE-7-KE": {joseStandard, ""},
	}
	for _, alg := range JWEKeyManagementAlgs {
		if _, ok := rows[alg]; ok {
			continue
		}
		if strings.HasPrefix(alg, "ML-KEM-") {
			rows[alg] = joseRow{joseIya, jwePendingMLKEM}
		} else {
			rows[alg] = joseRow{joseIya, jwePendingHPKE}
		}
	}
	return rows
}()

// jweProviderOf names the provider of a JWE alg, or "" for one that is not
// in the table.
func jweProviderOf(alg string) string {
	return jweProviders[alg].provider
}

// joseDecryptJWE opens a compact JWE whose alg is a standard row with jwx,
// under the key decryptJWE chose; header is its protected header, already
// decoded. decryptJWE has decoded the five segments strictly; the header's
// own base64url members (epk's x and y, apu, apv, ek) are checked strictly here,
// before jwx decodes them. Every failure is errJWEDecrypt.
func joseDecryptJWE(token, alg string, header map[string]any, key *decryptionKey) ([]byte, error) {
	algorithm, ok := jwa.LookupKeyEncryptionAlgorithm(alg)
	if !ok || jweProviderOf(alg) != joseStandard {
		return nil, errJWEDecrypt
	}
	for _, name := range []string{"apu", "apv", "ek"} {
		if _, err := headerBytes(header, name); err != nil {
			return nil, errJWEDecrypt
		}
	}
	if epk, present := header["epk"]; present {
		members, isObject := epk.(map[string]any)
		if !isObject {
			return nil, errJWEDecrypt
		}
		for _, name := range []string{"x", "y", "d"} {
			if _, err := headerBytes(members, name); err != nil {
				return nil, errJWEDecrypt
			}
		}
	}
	var raw any
	switch {
	case alg == "RSA-OAEP-256" && key.kty == "RSA":
		priv, err := rsaPrivateFromJWK(key.jwk)
		if err != nil || priv.N.BitLen() < minRSABits {
			return nil, errJWEDecrypt
		}
		raw = priv
	case (strings.HasPrefix(alg, "ECDH-ES") || strings.HasPrefix(alg, "HPKE-")) && key.kty == "EC":
		priv, err := ecdhPrivateFromJWK(key.jwk)
		if err != nil {
			return nil, errJWEDecrypt
		}
		raw = priv
	case strings.HasPrefix(alg, "HPKE-") && key.kty == "OKP" && key.crv == "X25519":
		d, err := jwkBytes(key.jwk, "d")
		if err != nil {
			return nil, errJWEDecrypt
		}
		priv, err := ecdh.X25519().NewPrivateKey(d)
		if err != nil {
			return nil, errJWEDecrypt
		}
		raw = priv
	default:
		return nil, errJWEDecrypt
	}
	plaintext, err := jwe.Decrypt([]byte(token), jwe.WithKey(algorithm, raw))
	if err != nil {
		return nil, errJWEDecrypt
	}
	return plaintext, nil
}

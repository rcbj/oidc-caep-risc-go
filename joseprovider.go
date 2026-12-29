// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

// The JOSE provider (shared, apart from the package line, by the Go auth
// libraries: saml2-sp-go, wsfed-caep-go, oidc-caep-risc-go and
// gnap-caep-risc-go; change them together). jwsProviders is the one table
// that says who verifies and signs each JWS algorithm:
//
//   - standard: github.com/lestrrat-go/jwx/v4, with its released ES256K
//     companion github.com/jwx-go/es256k/v4. jwx parses the compact JWS,
//     checks the protected header (the alg must be the one asked for, crit,
//     b64), imports the JWK and verifies or signs.
//   - iya: this library's own code (sigalgs.go, signkeys.go), for the
//     algorithms no released library supports yet. Each one is registered
//     with jwx once per process (jws.RegisterVerifier and jws.RegisterSigner,
//     which call jwa.RegisterSignatureAlgorithm), so jwx still parses and
//     checks the token and only the signature arithmetic is ours. EdDSA on
//     an Ed448 key cannot be registered (EdDSA is a jwx built-in, and
//     replacing it would change Ed25519 for every jwx user in the process),
//     so the callers dispatch it to sigalgs.go before jwx is called.
//
// Moving an iya row to standard is changing its provider here once the
// release its pending text names ships and passes the interop vectors;
// joseprovider_test.go lists every iya row with its pending text, so the
// move is a checklist item. The policy above both providers (which
// algorithms a caller accepts, the key chosen by kid from the JWKS and never
// from the token, the key type bound to the algorithm, RSA of 2048 bits or
// more, crit refused, the error messages) stays in the callers, unchanged.

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	_ "github.com/jwx-go/es256k/v4" // registers ES256K and secp256k1 with jwx
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

// The two providers.
const (
	joseStandard = "standard"
	joseIya      = "iya"
)

// joseEdDSAEd448 is the jwsProviders row of EdDSA on an Ed448 key.
const joseEdDSAEd448 = "EdDSA/Ed448"

// joseRow is one algorithm's provider and, for an iya row, what has to be
// released before it can move to standard.
type joseRow struct {
	provider string
	pending  string
}

const (
	josePendingSLHDSA    = "SLH-DSA (FIPS 205) in github.com/lestrrat-go/jwx/v4 (v4.9.0 has none)"
	josePendingComposite = "a released, non-experimental github.com/jwx-go/compsig/v4 for draft-ietf-jose-pq-composite-sigs (experimental at jwx v4.9.0)"
	josePendingEd448     = "EdDSA (RFC 8037) on an Ed448 key in jwx (github.com/jwx-go/ed448/v4 v4.0.5 registers only the RFC 9864 name Ed448)"
)

// jwsProviders is the only place a JWS provider is chosen. A name that is
// not here is not a JWS algorithm this library knows; which of these a
// caller accepts is the caller's own list.
var jwsProviders = map[string]joseRow{
	"RS256":              {joseStandard, ""},
	"RS384":              {joseStandard, ""},
	"RS512":              {joseStandard, ""},
	"PS256":              {joseStandard, ""},
	"PS384":              {joseStandard, ""},
	"PS512":              {joseStandard, ""},
	"ES256":              {joseStandard, ""},
	"ES384":              {joseStandard, ""},
	"ES512":              {joseStandard, ""},
	"ES256K":             {joseStandard, ""},
	"HS256":              {joseStandard, ""},
	"HS384":              {joseStandard, ""},
	"HS512":              {joseStandard, ""},
	"EdDSA":              {joseStandard, ""},
	joseEdDSAEd448:       {joseIya, josePendingEd448},
	"Ed25519":            {joseStandard, ""},
	"ML-DSA-44":          {joseStandard, ""},
	"ML-DSA-65":          {joseStandard, ""},
	"ML-DSA-87":          {joseStandard, ""},
	"SLH-DSA-SHA2-128s":  {joseIya, josePendingSLHDSA},
	"SLH-DSA-SHAKE-128s": {joseIya, josePendingSLHDSA},
	"ML-DSA-44-ES256":    {joseIya, josePendingComposite},
	"ML-DSA-65-ES256":    {joseIya, josePendingComposite},
	"ML-DSA-65-ES384":    {joseIya, josePendingComposite},
	"ML-DSA-87-ES384":    {joseIya, josePendingComposite},
	"ML-DSA-44-Ed25519":  {joseIya, josePendingComposite},
	"ML-DSA-65-Ed25519":  {joseIya, josePendingComposite},
	"ML-DSA-87-Ed448":    {joseIya, josePendingComposite},
}

// jwsProviderOf names the provider of alg on a key of curve crv (empty for
// a key without one), or "" for an algorithm that is not in the table.
func jwsProviderOf(alg, crv string) string {
	if alg == "EdDSA" && crv == "Ed448" {
		alg = joseEdDSAEd448
	}
	return jwsProviders[alg].provider
}

// joseIyaVerifier is a public key the iya verifier checks a signature with.
// The method is exported so the check works across packages: jwx's registry
// is process-wide, and when two of these libraries are linked into one
// program the last registration serves both.
type joseIyaVerifier interface {
	VerifyJOSE(alg string, msg, sig []byte) bool
}

var joseRegisterOnce sync.Once

// joseRegister registers the iya algorithms with jwx, once per process. jwx's
// registries are process-wide and are never written after this.
func joseRegister() {
	joseRegisterOnce.Do(func() {
		for name, row := range jwsProviders {
			if row.provider != joseIya || name == joseEdDSAEd448 {
				continue
			}
			alg := jwa.NewSignatureAlgorithm(name)
			if err := jws.RegisterVerifier(alg, joseVerifierFor(name)); err != nil {
				panic(err)
			}
			if err := jws.RegisterSigner(alg, jws.SignerFunc(joseIyaSign)); err != nil {
				panic(err)
			}
		}
	})
}

func joseVerifierFor(name string) jws.VerifierFunc {
	return func(key any, payload, signature []byte) error {
		pub, ok := key.(joseIyaVerifier)
		if !ok || !pub.VerifyJOSE(name, payload, signature) {
			return errors.New("the signature does not verify")
		}
		return nil
	}
}

// joseIyaSign signs with an iya key: a crypto.Signer that signs the message
// itself (crypto.Hash(0)), as ML-DSA, SLH-DSA and the composites do.
func joseIyaSign(key any, payload []byte) ([]byte, error) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("a %T key does not sign", key)
	}
	return signer.Sign(rand.Reader, payload, crypto.Hash(0))
}

// joseAlgorithm is jwx's algorithm object for alg.
func joseAlgorithm(alg string) (jwa.SignatureAlgorithm, error) {
	joseRegister()
	found, ok := jwa.LookupSignatureAlgorithm(alg)
	if !ok {
		return jwa.EmptySignatureAlgorithm(), fmt.Errorf("jwx does not know %s", alg)
	}
	return found, nil
}

// joseStandardKey imports a public JWK with jwx for a standard row. Only the
// key type and its key material are given to jwx (and, for AKP, the alg the
// key is bound to), so members such as use, alg, x5c and key_ops, which the
// caller has already judged, cannot change what is imported. An RSA key
// under minBits is refused.
func joseStandardKey(raw map[string]any, minBits int) (jwk.Key, error) {
	material := map[string]any{"kty": raw["kty"]}
	var members []string
	switch raw["kty"] {
	case "RSA":
		members = []string{"n", "e"}
	case "EC":
		members = []string{"crv", "x", "y"}
	case "OKP":
		members = []string{"crv", "x"}
	case "AKP":
		members = []string{"alg", "pub"}
	case "oct":
		members = []string{"k"}
	default:
		return nil, fmt.Errorf("unsupported kty %v", raw["kty"])
	}
	for _, name := range members {
		if value, ok := raw[name]; ok {
			material[name] = value
		}
	}
	text, err := json.Marshal(material)
	if err != nil {
		return nil, err
	}
	key, err := jwk.ParseKey(text)
	if err != nil {
		return nil, err
	}
	if raw["kty"] == "RSA" {
		pub, err := jwk.Export[*rsa.PublicKey](key)
		if err != nil {
			return nil, err
		}
		if pub.N.BitLen() < minBits {
			return nil, fmt.Errorf("the RSA key has %d bits; at least %d are required", pub.N.BitLen(), minBits)
		}
	}
	return key, nil
}

// joseVerifyCompact verifies a compact JWS under alg with key through jwx and
// returns the payload jwx verified. key is a jwk.Key from joseStandardKey for
// a standard row, or a joseIyaVerifier for an iya row.
func joseVerifyCompact(token, alg string, key any) ([]byte, error) {
	algorithm, err := joseAlgorithm(alg)
	if err != nil {
		return nil, err
	}
	return jws.Verify([]byte(token), jws.WithKey(algorithm, key), jws.WithCompact(), jws.WithStrictECDSA(true))
}

// joseSignInput signs a JWS signing input (RFC 7515 section 5.1) with jwx's
// signer for alg: the standard one, or the registered iya one. key is the
// key jwx's signer takes (a crypto.Signer).
func joseSignInput(alg string, key any, input []byte) ([]byte, error) {
	algorithm, err := joseAlgorithm(alg)
	if err != nil {
		return nil, err
	}
	signer, err := jws.SignerFor(algorithm)
	if err != nil {
		return nil, err
	}
	return signer.Sign(key, input)
}

// joseKeyFits reports whether a jwx key may verify alg: the key type, the
// curve, the algorithm an AKP key is bound to, and RSA of minBits or more.
func joseKeyFits(alg string, key jwk.Key, minBits int) bool {
	field := func(name string) string {
		value, _ := key.Field(name)
		text, _ := value.(string)
		if text == "" {
			if stringer, ok := value.(fmt.Stringer); ok {
				text = stringer.String()
			}
		}
		return text
	}
	kty := key.KeyType().String()
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		pub, err := jwk.Export[*rsa.PublicKey](key)
		return kty == "RSA" && err == nil && pub.N.BitLen() >= minBits
	case "ES256":
		return kty == "EC" && field("crv") == "P-256"
	case "ES384":
		return kty == "EC" && field("crv") == "P-384"
	case "ES512":
		return kty == "EC" && field("crv") == "P-521"
	case "ES256K":
		return kty == "EC" && field("crv") == "secp256k1"
	case "EdDSA", "Ed25519":
		return kty == "OKP" && field("crv") == "Ed25519"
	case "HS256", "HS384", "HS512":
		return kty == "oct"
	}
	return kty == "AKP" && field("alg") == alg
}

// joseVerifyToken verifies a compact JWS with a key from the caller's key
// reader: a jwk.Key for a standard row is verified by jwx, which parses the
// token again and checks its protected header; a joseIyaVerifier through
// jwx's registry; EdDSA on an Ed448 key (which jwx cannot take) with
// verifyEd448 over the signing input the caller split. It returns the
// payload octets jwx verified (nil on the Ed448 route, where the caller's own
// split is the payload), and whether the signature verified.
func joseVerifyToken(token, alg string, key any, minBits int, input, sig []byte) ([]byte, bool) {
	if !joseStrictSegments(token) {
		return nil, false
	}
	switch pub := key.(type) {
	case ed448PublicKey:
		return nil, alg == "EdDSA" && verifyEd448(pub, input, sig)
	case jwk.Key:
		if !joseKeyFits(alg, pub, minBits) {
			return nil, false
		}
	case joseIyaVerifier:
		if jwsProviders[alg].provider != joseIya {
			return nil, false
		}
	default:
		return nil, false
	}
	payload, err := joseVerifyCompact(token, alg, key)
	if err != nil {
		return nil, false
	}
	return payload, true
}

// joseStrictSegments reports whether every segment of a compact JWS is
// base64url decoded strictly (no padding, unused trailing bits zero), so a
// token has one encoding whichever provider verifies it.
func joseStrictSegments(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if _, err := base64.RawURLEncoding.Strict().DecodeString(part); err != nil {
			return false
		}
	}
	return true
}

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"hash"
	"math/big"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

type algSpec struct {
	kty  string
	hash string
	mode string
}

var algSpecs = map[string]algSpec{
	"RS256":   {"RSA", "sha256", "pkcs1"},
	"RS384":   {"RSA", "sha384", "pkcs1"},
	"RS512":   {"RSA", "sha512", "pkcs1"},
	"PS256":   {"RSA", "sha256", "pss"},
	"PS384":   {"RSA", "sha384", "pss"},
	"PS512":   {"RSA", "sha512", "pss"},
	"ES256":   {"EC", "sha256", "p1363"},
	"ES384":   {"EC", "sha384", "p1363"},
	"ES512":   {"EC", "sha512", "p1363"},
	"ES256K":  {"EC", "sha256", "es256k"},
	"EdDSA":   {"OKP", "", "eddsa"},
	"Ed25519": {"OKP", "", "eddsa"},
	"HS256":   {"oct", "sha256", "hmac"},
	"HS384":   {"oct", "sha384", "hmac"},
	"HS512":   {"oct", "sha512", "hmac"},
}

// pqJWSAlgs are verified with an AKP key (RFC 9964): ML-DSA (FIPS 204),
// SLH-DSA (FIPS 205) and composite ML-DSA (draft-ietf-jose-pq-composite-sigs).
var pqJWSAlgs = []string{
	"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
	"ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
	"ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
}

func init() {
	for _, alg := range pqJWSAlgs {
		algSpecs[alg] = algSpec{"AKP", "", "akp"}
	}
}

// minRSABits is the smallest RSA modulus a signature is accepted from.
const minRSABits = 2048

// AsymmetricJWSAlgs are the asymmetric JWS algorithms this client verifies.
// HMAC algorithms are accepted only when an ID token names one explicitly.
var AsymmetricJWSAlgs = []string{
	"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "ES256K", "EdDSA", "Ed25519",
	"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
	"ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
	"ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
}

// SupportedJWSAlgs are the algorithms a Security Event Token may use.
var SupportedJWSAlgs = []string{
	"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "ES256K", "EdDSA", "Ed25519",
	"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
	"ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
	"ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
}

func hashOf(name string) (crypto.Hash, func() hash.Hash) {
	switch name {
	case "sha384":
		return crypto.SHA384, sha512.New384
	case "sha512":
		return crypto.SHA512, sha512.New
	default:
		return crypto.SHA256, sha256.New
	}
}

func digest(name string, data []byte) []byte {
	_, fn := hashOf(name)
	h := fn()
	h.Write(data)
	return h.Sum(nil)
}

func curveOf(alg string) elliptic.Curve {
	switch alg {
	case "ES384":
		return elliptic.P384()
	case "ES512":
		return elliptic.P521()
	default:
		return elliptic.P256()
	}
}

func curveSize(curve elliptic.Curve) int {
	switch curve {
	case elliptic.P384():
		return 48
	case elliptic.P521():
		return 66
	default:
		return 32
	}
}

func algForCurve(curve elliptic.Curve) string {
	switch curve {
	case elliptic.P256():
		return "ES256"
	case elliptic.P384():
		return "ES384"
	case elliptic.P521():
		return "ES512"
	default:
		return ""
	}
}

// LoadPrivateKey reads a private key (PEM: PKCS #8, SEC 1 or PKCS #1; or a
// private JWK) that must be able to sign alg. RSA keys under 2048 bits, EC
// curves other than P-256, P-384, P-521 and secp256k1 (named by OID) and
// X25519/X448 keys are refused. The result is *rsa.PrivateKey,
// *ecdsa.PrivateKey or ed25519.PrivateKey for those types, and the library's
// own key type for ES256K, Ed448 and the post-quantum algorithms; SignJWS
// takes any of them.
func LoadPrivateKey(pemText, alg string) (any, error) {
	spec, ok := algSpecs[alg]
	if !ok || spec.mode == "hmac" {
		return nil, fmtErr("config", "the private key could not be read as %s: unsupported algorithm", alg)
	}
	key, err := loadSigningKey(pemText, alg, nil, "the private key")
	if err != nil {
		return nil, err
	}
	if goKey := key.goKey(); goKey != nil {
		return goKey, nil
	}
	return key, nil
}

// loadSigningKey reads a signing key and checks that it can sign alg (or
// chooses its default when alg is empty), and that advertised, when not nil,
// lists it.
func loadSigningKey(text, alg string, advertised []string, what string) (*signingKey, error) {
	key, err := parseSigningKey(text)
	if err != nil {
		shown := alg
		if shown == "" {
			shown = "a signing key"
		}
		return nil, errCause("config", what+" could not be read as "+shown+": "+err.Error(), err)
	}
	if _, err := key.chooseAlg(alg, advertised); err != nil {
		return nil, errCause("config", what+": "+err.Error(), err)
	}
	return key, nil
}

// signerOf turns a key SignJWS was given into the library's signing key.
func signerOf(key any) (*signingKey, error) {
	switch k := key.(type) {
	case *signingKey:
		return k, nil
	case *rsa.PrivateKey:
		return signingKeyFromRSA(k)
	case *ecdsa.PrivateKey:
		if algForCurve(k.Curve) == "" {
			return nil, errCode("protocol", "the EC key's curve is not P-256, P-384 or P-521")
		}
		return &signingKey{kind: keyKindEC, ec: k}, nil
	case ed25519.PrivateKey:
		return &signingKey{kind: keyKindEd25519, ed: k}, nil
	}
	return nil, errCode("protocol", "the key cannot sign")
}

// SignJWS signs a JWS signing input with alg: HMAC with a []byte secret, or
// any key LoadPrivateKey returns (the key must fit alg).
func SignJWS(key any, alg string, input []byte) ([]byte, error) {
	spec, ok := algSpecs[alg]
	if !ok {
		return nil, fmtErr("protocol", "the client assertion could not be signed: unsupported algorithm")
	}
	if spec.mode == "hmac" {
		sig, err := signRaw(key, spec, input)
		if err != nil {
			return nil, errCause("protocol", "the client assertion could not be signed: "+err.Error(), err)
		}
		return sig, nil
	}
	signer, err := signerOf(key)
	if err != nil {
		return nil, errCause("protocol", "the client assertion could not be signed: "+err.Error(), err)
	}
	sig, err := signer.sign(alg, input)
	if err != nil {
		return nil, errCause("protocol", "the client assertion could not be signed: "+err.Error(), err)
	}
	return sig, nil
}

func signRaw(key any, spec algSpec, input []byte) ([]byte, error) {
	if spec.mode != "hmac" {
		return nil, errCode("protocol", "unsupported algorithm")
	}
	secret, ok := key.([]byte)
	if !ok {
		return nil, errCode("protocol", "hmac key is not bytes")
	}
	// HMAC is this library's own (crypto/hmac), outside the shared JOSE
	// provider's table.
	_, fn := hashOf(spec.hash)
	mac := hmac.New(fn, secret)
	mac.Write(input)
	return mac.Sum(nil), nil
}

func concatRS(r, s *big.Int, size int) []byte {
	out := make([]byte, size*2)
	rb := r.Bytes()
	sb := s.Bytes()
	copy(out[size-len(rb):size], rb)
	copy(out[2*size-len(sb):], sb)
	return out
}

// VerifySignature reports whether signature matches. A malformed signature is a miss.
// The library's policy is checked here (the key type and curve bound to alg,
// RSA of 2048 bits or more); the signature is checked by the JOSE provider
// (joseprovider.go): jwx's verifier for a standard row, sigalgs.go for an iya
// one (EdDSA on Ed448, SLH-DSA, the composites), never through jwx. HMAC is
// crypto/hmac.
func VerifySignature(key any, alg string, input, signature []byte) bool {
	spec, ok := algSpecs[alg]
	if !ok || key == nil {
		return false
	}
	switch spec.mode {
	case "hmac":
		// crypto/hmac, compared in constant time.
		secret, ok := key.([]byte)
		if !ok {
			return false
		}
		_, fn := hashOf(spec.hash)
		mac := hmac.New(fn, secret)
		mac.Write(input)
		return hmac.Equal(mac.Sum(nil), signature)
	case "pkcs1", "pss":
		pub, ok := rsaPublic(key)
		return ok && pub.N.BitLen() >= minRSABits && joseVerifyInput(alg, pub, input, signature)
	case "p1363":
		pub, ok := key.(*ecdsa.PublicKey)
		return ok && algForCurve(pub.Curve) == alg && joseVerifyInput(alg, pub, input, signature)
	case "es256k":
		// An iya row (joseprovider.go): sigalgs.go verifies it.
		pub, ok := key.(*secp256k1PublicKey)
		return ok && pub.VerifyJOSE(alg, input, signature)
	case "eddsa":
		// EdDSA runs the curve the key names (RFC 8037); Ed25519 only Ed25519.
		switch pub := key.(type) {
		case ed25519.PublicKey:
			return joseVerifyInput(alg, pub, input, signature)
		case ed448PublicKey:
			return alg == "EdDSA" && verifyEd448(pub, input, signature)
		}
		return false
	case "akp":
		switch pub := key.(type) {
		case *akpPublicKey:
			if jwsProviderOf(alg, "") == joseStandard {
				// ML-DSA: jwx imports the key and verifies.
				jwkKey, err := joseStandardKey(map[string]any{"kty": "AKP", "alg": pub.Alg, "pub": B64URLEncode(pub.Pub)}, minRSABits)
				return err == nil && pub.Alg == alg && joseVerifyInput(alg, jwkKey, input, signature)
			}
			return pub.VerifyJOSE(alg, input, signature)
		}
		return false
	default:
		return false
	}
}

// joseVerifyInput checks a signature over a JWS signing input with jwx's
// verifier for a standard row; joseAlgorithm refuses any other.
func joseVerifyInput(alg string, key any, input, signature []byte) bool {
	algorithm, err := joseAlgorithm(alg)
	if err != nil {
		return false
	}
	verifier, err := jws.VerifierFor(algorithm)
	return err == nil && verifier.Verify(key, input, signature) == nil
}

// verifyTokenWithJWK verifies a whole compact JWS with one JWKS key through
// the JOSE provider: jwx parses and verifies the token for a standard row
// (the key imported by jwx), and sigalgs.go verifies an iya row after the
// provider has checked its header. key is what PublicKeyFromJWK read from
// jwk.
func verifyTokenWithJWK(token, alg string, jwk map[string]any, key any, input, signature []byte) bool {
	if jwsProviderOf(alg, sprint(jwk["crv"])) == joseStandard {
		if _, isAKP := key.(*akpPublicKey); isAKP && sprint(jwk["alg"]) != alg {
			return false
		}
		jwkKey, err := joseStandardKey(jwk, minRSABits)
		if err != nil {
			return false
		}
		_, ok := joseVerifyToken(token, alg, jwkKey, minRSABits, input, signature)
		return ok
	}
	_, ok := joseVerifyToken(token, alg, key, minRSABits, input, signature)
	return ok
}

func rsaPublic(key any) (*rsa.PublicKey, bool) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return k, true
	case *rsa.PrivateKey:
		return &k.PublicKey, true
	default:
		return nil, false
	}
}

func PublicKeyFromJWK(jwk map[string]any) (any, error) {
	kty := sprint(jwk["kty"])
	key, err := publicFromJWK(jwk, kty)
	if err != nil {
		if _, ok := err.(*OidcError); ok {
			return nil, err
		}
		kid := sprint(jwk["kid"])
		return nil, errCause("signature", "the transmitter's key "+kid+" cannot be read: "+err.Error(), err)
	}
	if key == nil {
		return nil, fmtErr("signature", "the key type %s cannot be read", kty)
	}
	return key, nil
}

// publicFromJWK reads a public JWK. jwx imports the standard keys (RSA, EC on
// P-256/384/521, OKP Ed25519) and they are returned as Go's key
// types (*rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey); an OKP Ed448
// and every AKP key are read here (sigalgs.go), as the iya verifier and the
// alg binding need them.
func publicFromJWK(jwk map[string]any, kty string) (any, error) {
	for _, name := range []string{"n", "e", "x", "y"} {
		if value, present := jwk[name]; present {
			if _, err := B64URLDecode(sprint(value), name); err != nil {
				return nil, err
			}
		}
	}
	switch kty {
	case "RSA":
		if _, nOK := asString(jwk["n"]); !nOK {
			return nil, errCode("signature", "missing modulus")
		}
		if _, eOK := asString(jwk["e"]); !eOK {
			return nil, errCode("signature", "missing modulus")
		}
	case "EC":
		crv := sprint(jwk["crv"])
		if crv == "secp256k1" {
			// ES256K is an iya row: the key is read here, never by jwx.
			key, err := joseSecp256k1Key(jwk)
			if err != nil {
				return nil, errCode("signature", "EC coordinate length")
			}
			return key, nil
		}
		size := map[string]int{"P-256": 32, "P-384": 48, "P-521": 66}[crv]
		if size == 0 {
			return nil, errCode("signature", "unknown curve")
		}
		xb, _ := B64URLDecode(sprint(jwk["x"]), "x")
		yb, _ := B64URLDecode(sprint(jwk["y"]), "y")
		if len(xb) != size || len(yb) != size {
			return nil, errCode("signature", "EC coordinate length")
		}
	case "OKP":
		crv := sprint(jwk["crv"])
		if crv != "Ed25519" && crv != "Ed448" {
			return nil, errCode("signature", "unsupported curve "+crv)
		}
		xb, err := B64URLDecode(sprint(jwk["x"]), "x")
		if err != nil {
			return nil, err
		}
		if crv == "Ed448" {
			return ed448FromX(xb)
		}
		if len(xb) != ed25519.PublicKeySize {
			return nil, errCode("signature", "Ed25519 length")
		}
	case "AKP":
		return akpFromJWK(jwk)
	default:
		return nil, nil
	}
	key, err := joseStandardKey(jwk, 0)
	if err != nil {
		return nil, err
	}
	return joseExportRaw(key)
}

// joseExportRaw is the Go key a jwx key holds.
func joseExportRaw(key jwk.Key) (any, error) {
	return jwk.Export[any](key)
}

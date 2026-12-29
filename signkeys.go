// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

// Signing with every JWS algorithm iya-sts accepts from a client
// (sig-interop-vectors OUTBOUND_SPEC.md section 1.1): RS256/384/512,
// PS256/384/512, ES256/384/512, ES256K, EdDSA on Ed25519 and Ed448, ML-DSA
// (FIPS 204, RFC 9964), SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s (FIPS 205)
// and the seven composite ML-DSA algorithms (draft-ietf-jose-pq-composite-sigs,
// the -07 encoding for the -07 names). The signature formats are the ones
// sigalgs.go verifies. ML-DSA is Go's crypto/mldsa; Ed448 and SLH-DSA come
// from github.com/cloudflare/circl and secp256k1 from
// github.com/decred/dcrd/dcrec/secp256k1, the libraries verification uses.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// The kinds of key the library signs with.
const (
	keyKindRSA       = "RSA"
	keyKindEC        = "EC"
	keyKindSecp256k1 = "secp256k1"
	keyKindEd25519   = "Ed25519"
	keyKindEd448     = "Ed448"
	keyKindAKP       = "AKP"
)

// minOwnRSABits is the smallest RSA key the library signs with (iya-sts
// refuses smaller keys; in product mode it wants 3072).
const minOwnRSABits = 2048

// signingKey is a private key the library signs with: RSA of 2048 bits or
// more, ECDSA on P-256, P-384, P-521 or secp256k1, Ed25519, Ed448, or an AKP
// key (ML-DSA, SLH-DSA, composite ML-DSA) bound to one algorithm.
type signingKey struct {
	kind  string
	rsa   *rsa.PrivateKey
	ec    *ecdsa.PrivateKey
	k1    *secp256k1.PrivateKey
	ed    ed25519.PrivateKey
	ed448 ed448.PrivateKey
	akp   *akpPrivate
}

// akpPrivate is an AKP private key: the algorithm, its parts and the public
// key as published (for an ECDSA composite, the -07 form 0x04 || x || y).
type akpPrivate struct {
	alg   string
	spec  akpSpec
	mldsa *mldsa.PrivateKey
	slh   *slhdsa.PrivateKey
	ec    *ecdsa.PrivateKey
	ed    ed25519.PrivateKey
	ed448 ed448.PrivateKey
	seed  []byte
	trad  []byte
	pub   []byte
}

// Object identifiers of the private keys the library reads (PKCS #8).
var (
	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAPSS        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidECPublicKey   = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidP256          = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidP384          = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidP521          = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
	oidSecp256k1     = asn1.ObjectIdentifier{1, 3, 132, 0, 10}
	oidX25519        = asn1.ObjectIdentifier{1, 3, 101, 110}
	oidX448          = asn1.ObjectIdentifier{1, 3, 101, 111}
	oidEd25519       = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidEd448         = asn1.ObjectIdentifier{1, 3, 101, 113}
)

// akpOIDs names the AKP algorithm of each post-quantum PKCS #8 OID: ML-DSA
// (RFC 9881), SLH-DSA (RFC 9909) and composite ML-DSA (RFC 10073).
var akpOIDs = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"1.3.6.1.5.5.7.6.40":      "ML-DSA-44-ES256",
	"1.3.6.1.5.5.7.6.45":      "ML-DSA-65-ES256",
	"1.3.6.1.5.5.7.6.46":      "ML-DSA-65-ES384",
	"1.3.6.1.5.5.7.6.49":      "ML-DSA-87-ES384",
	"1.3.6.1.5.5.7.6.39":      "ML-DSA-44-Ed25519",
	"1.3.6.1.5.5.7.6.48":      "ML-DSA-65-Ed25519",
	"1.3.6.1.5.5.7.6.51":      "ML-DSA-87-Ed448",
}

func akpOIDOf(alg string) (asn1.ObjectIdentifier, bool) {
	for text, name := range akpOIDs {
		if name != alg {
			continue
		}
		var oid asn1.ObjectIdentifier
		for _, part := range strings.Split(text, ".") {
			var n int
			fmt.Sscanf(part, "%d", &n)
			oid = append(oid, n)
		}
		return oid, true
	}
	return nil, false
}

type pkcs8Key struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
}

type sec1Key struct {
	Version       int
	PrivateKey    []byte
	NamedCurveOID asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	PublicKey     asn1.BitString        `asn1:"optional,explicit,tag:1"`
}

// parseSigningKeyPEM reads the first private key in PEM text: PKCS #8
// ("PRIVATE KEY"), SEC 1 ("EC PRIVATE KEY") or PKCS #1 ("RSA PRIVATE KEY").
func parseSigningKeyPEM(text string) (*signingKey, error) {
	rest := []byte(text)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, errors.New("no PEM private key")
		}
		switch block.Type {
		case "PRIVATE KEY":
			return signingKeyFromPKCS8(block.Bytes)
		case "EC PRIVATE KEY":
			return signingKeyFromSEC1(block.Bytes, nil)
		case "RSA PRIVATE KEY":
			key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			return signingKeyFromRSA(key)
		}
	}
}

func signingKeyFromRSA(key *rsa.PrivateKey) (*signingKey, error) {
	if key.N.BitLen() < minOwnRSABits {
		return nil, fmt.Errorf("the RSA key has %d bits; at least %d are required", key.N.BitLen(), minOwnRSABits)
	}
	return &signingKey{kind: keyKindRSA, rsa: key}, nil
}

func curveOfOID(oid asn1.ObjectIdentifier) (elliptic.Curve, bool) {
	switch {
	case oid.Equal(oidP256):
		return elliptic.P256(), true
	case oid.Equal(oidP384):
		return elliptic.P384(), true
	case oid.Equal(oidP521):
		return elliptic.P521(), true
	}
	return nil, false
}

func unsupportedCurve(oid asn1.ObjectIdentifier) error {
	return fmt.Errorf("the EC key's curve %s is not one the library signs with (P-256, P-384, P-521, secp256k1)", oid.String())
}

// signingKeyFromSEC1 reads an RFC 5915 ECPrivateKey. The curve comes from its
// OID (or from the PKCS #8 parameters), never from the key's size.
func signingKeyFromSEC1(der []byte, curveOID asn1.ObjectIdentifier) (*signingKey, error) {
	var parsed sec1Key
	if rest, err := asn1.Unmarshal(der, &parsed); err != nil || len(rest) != 0 {
		return nil, errors.New("the EC private key is not an ECPrivateKey")
	}
	if len(parsed.NamedCurveOID) > 0 {
		if len(curveOID) > 0 && !curveOID.Equal(parsed.NamedCurveOID) {
			return nil, errors.New("the EC private key names two different curves")
		}
		curveOID = parsed.NamedCurveOID
	}
	if len(curveOID) == 0 {
		return nil, errors.New("the EC private key does not name its curve")
	}
	if curveOID.Equal(oidSecp256k1) {
		if len(parsed.PrivateKey) != 32 {
			return nil, errors.New("a secp256k1 private key is 32 octets")
		}
		var scalar secp256k1.ModNScalar
		if overflow := scalar.SetByteSlice(parsed.PrivateKey); overflow || scalar.IsZero() {
			return nil, errors.New("the secp256k1 private key is out of range")
		}
		return &signingKey{kind: keyKindSecp256k1, k1: secp256k1.NewPrivateKey(&scalar)}, nil
	}
	curve, ok := curveOfOID(curveOID)
	if !ok {
		return nil, unsupportedCurve(curveOID)
	}
	key, err := ecdsaFromScalar(curve, parsed.PrivateKey)
	if err != nil {
		return nil, err
	}
	return &signingKey{kind: keyKindEC, ec: key}, nil
}

func ecdsaFromScalar(curve elliptic.Curve, d []byte) (*ecdsa.PrivateKey, error) {
	size := (curve.Params().BitSize + 7) / 8
	if len(d) > size {
		return nil, errors.New("the EC private key is too long for its curve")
	}
	padded := make([]byte, size)
	copy(padded[size-len(d):], d)
	key, err := ecdsa.ParseRawPrivateKey(curve, padded)
	if err != nil {
		return nil, fmt.Errorf("the EC private key cannot be read: %w", err)
	}
	return key, nil
}

// signingKeyFromPKCS8 reads a PKCS #8 OneAsymmetricKey by its algorithm OID.
func signingKeyFromPKCS8(der []byte) (*signingKey, error) {
	var parsed pkcs8Key
	if _, err := asn1.Unmarshal(der, &parsed); err != nil {
		return nil, errors.New("the private key is not PKCS #8")
	}
	oid := parsed.Algo.Algorithm
	switch {
	case oid.Equal(oidRSAEncryption):
		key, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, err
		}
		return signingKeyFromRSA(key.(*rsa.PrivateKey))
	case oid.Equal(oidRSAPSS):
		return nil, errors.New("an RSASSA-PSS (id-RSASSA-PSS) key is not read; give the RSA key as rsaEncryption and choose PS256, PS384 or PS512 with the alg option")
	case oid.Equal(oidECPublicKey):
		var curveOID asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(parsed.Algo.Parameters.FullBytes, &curveOID); err != nil {
			return nil, errors.New("the EC private key does not name its curve")
		}
		return signingKeyFromSEC1(parsed.PrivateKey, curveOID)
	case oid.Equal(oidEd25519):
		key, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, err
		}
		return &signingKey{kind: keyKindEd25519, ed: key.(ed25519.PrivateKey)}, nil
	case oid.Equal(oidEd448):
		var seed []byte
		if _, err := asn1.Unmarshal(parsed.PrivateKey, &seed); err != nil || len(seed) != ed448.SeedSize {
			return nil, errors.New("an Ed448 private key is 57 octets")
		}
		return &signingKey{kind: keyKindEd448, ed448: ed448.NewKeyFromSeed(seed)}, nil
	case oid.Equal(oidX25519), oid.Equal(oidX448):
		return nil, errors.New("an X25519 or X448 key is a key-agreement key; it cannot sign")
	}
	alg, ok := akpOIDs[oid.String()]
	if !ok {
		return nil, fmt.Errorf("a private key of type %s is not one the library signs with", oid.String())
	}
	return akpFromPKCS8(alg, parsed.PrivateKey)
}

// akpFromPKCS8 reads the privateKey octets of an ML-DSA (RFC 9881: seed,
// expandedKey or both; the seed is required), SLH-DSA (RFC 9909: the 64-octet
// key, bare or as an OCTET STRING) or composite (RFC 10073: the 32-octet
// ML-DSA seed followed by the traditional key) PKCS #8 key.
func akpFromPKCS8(alg string, raw []byte) (*signingKey, error) {
	spec := akpSpecs[alg]
	switch {
	case spec.slh != 0:
		if len(raw) != 64 {
			var inner []byte
			if _, err := asn1.Unmarshal(raw, &inner); err == nil {
				raw = inner
			}
		}
		return newAKPSigningKey(alg, raw, nil)
	case spec.trad == "":
		seed, err := mldsaSeedFromPKCS8(raw)
		if err != nil {
			return nil, err
		}
		return newAKPSigningKey(alg, seed, nil)
	default:
		return newAKPSigningKey(alg, raw, nil)
	}
}

func mldsaSeedFromPKCS8(raw []byte) ([]byte, error) {
	var value asn1.RawValue
	if _, err := asn1.Unmarshal(raw, &value); err != nil {
		return nil, errors.New("the ML-DSA private key cannot be read")
	}
	switch {
	case value.Class == asn1.ClassContextSpecific && value.Tag == 0 && !value.IsCompound:
		return value.Bytes, nil
	case value.Class == asn1.ClassUniversal && value.Tag == asn1.TagSequence:
		var both struct {
			Seed     []byte
			Expanded []byte
		}
		if _, err := asn1.Unmarshal(raw, &both); err != nil {
			return nil, errors.New("the ML-DSA private key cannot be read")
		}
		return both.Seed, nil
	}
	return nil, errors.New("an ML-DSA private key without its seed (expandedKey only) cannot be read; export it with the seed")
}

// newAKPSigningKey builds an AKP key from its private octets: the 32-octet
// ML-DSA seed, the 64-octet SLH-DSA key, or a composite's ML-DSA seed and
// traditional key (-07 ECDSA: an RFC 5915 ECPrivateKey; -03 ECDSA: the bare
// scalar; EdDSA: the RFC 8032 private key). pub, when given, must be the key's
// public key in either composite form.
func newAKPSigningKey(alg string, priv, pub []byte) (*signingKey, error) {
	spec, ok := akpSpecs[alg]
	if !ok {
		return nil, fmt.Errorf("%s is not an AKP signing algorithm", alg)
	}
	out := &akpPrivate{alg: alg, spec: spec}
	switch {
	case spec.slh != 0:
		if len(priv) != 64 {
			return nil, fmt.Errorf("an %s private key is 64 octets", alg)
		}
		key := slhdsa.PrivateKey{ID: spec.slh}
		if err := key.UnmarshalBinary(priv); err != nil {
			return nil, fmt.Errorf("the %s private key cannot be read", alg)
		}
		out.slh = &key
		public := key.PublicKey()
		out.pub, _ = public.MarshalBinary()
		out.seed = append([]byte(nil), priv...)
	default:
		if len(priv) < mldsa.PrivateKeySize || (spec.trad == "" && len(priv) != mldsa.PrivateKeySize) {
			return nil, fmt.Errorf("the %s private key must start with the 32-octet ML-DSA seed", alg)
		}
		key, err := mldsa.NewPrivateKey(spec.mldsa.params(), priv[:mldsa.PrivateKeySize])
		if err != nil {
			return nil, fmt.Errorf("the %s private key cannot be read", alg)
		}
		out.mldsa = key
		out.seed = append([]byte(nil), priv[:mldsa.PrivateKeySize]...)
		out.pub = key.PublicKey().Bytes()
		if spec.trad != "" {
			trad := priv[mldsa.PrivateKeySize:]
			tradPub, err := out.setTraditional(trad)
			if err != nil {
				return nil, err
			}
			out.pub = append(out.pub, tradPub...)
		}
	}
	if pub != nil && !akpPublicMatches(out, pub) {
		return nil, fmt.Errorf("the %s key's pub is not the public half of its priv", alg)
	}
	return &signingKey{kind: keyKindAKP, akp: out}, nil
}

// setTraditional reads the traditional half of a composite private key and
// returns its public key in the -07 form.
func (a *akpPrivate) setTraditional(trad []byte) ([]byte, error) {
	switch a.spec.trad {
	case tradEd25519:
		if len(trad) != ed25519.SeedSize {
			return nil, fmt.Errorf("the %s Ed25519 half is 32 octets", a.alg)
		}
		a.ed = ed25519.NewKeyFromSeed(trad)
		a.trad = append([]byte(nil), trad...)
		return append([]byte(nil), a.ed.Public().(ed25519.PublicKey)...), nil
	case tradEd448:
		if len(trad) != ed448.SeedSize {
			return nil, fmt.Errorf("the %s Ed448 half is 57 octets", a.alg)
		}
		a.ed448 = ed448.NewKeyFromSeed(trad)
		a.trad = append([]byte(nil), trad...)
		return append([]byte(nil), a.ed448.Public().(ed448.PublicKey)...), nil
	default:
		curve, field := elliptic.P256(), 32
		curveOID := oidP256
		if a.spec.trad == tradP384 {
			curve, field, curveOID = elliptic.P384(), 48, oidP384
		}
		var key *ecdsa.PrivateKey
		var err error
		if len(trad) == field {
			key, err = ecdsaFromScalar(curve, trad)
		} else {
			var parsed *signingKey
			parsed, err = signingKeyFromSEC1(trad, curveOID)
			if err == nil {
				key = parsed.ec
			}
		}
		if err != nil || key == nil {
			return nil, fmt.Errorf("the %s ECDSA half cannot be read", a.alg)
		}
		a.ec = key
		a.trad, err = marshalSEC1(key, nil)
		if err != nil {
			return nil, err
		}
		point, err := key.PublicKey.Bytes()
		if err != nil {
			return nil, err
		}
		return point, nil
	}
}

// akpPublicMatches compares a published pub with the key's own: the same
// octets, or for an ECDSA composite the -03 form (x || y without 0x04).
func akpPublicMatches(a *akpPrivate, pub []byte) bool {
	if bytes.Equal(pub, a.pub) {
		return true
	}
	if a.ec == nil || a.mldsa == nil {
		return false
	}
	n := a.spec.mldsa.publicLen
	if len(pub) != len(a.pub)-1 || !bytes.Equal(pub[:n], a.pub[:n]) {
		return false
	}
	return bytes.Equal(pub[n:], a.pub[n+1:])
}

// signingKeyFromJWK reads a private JWK: RSA, EC (P-256, P-384, P-521,
// secp256k1), OKP (Ed25519, Ed448) or AKP (priv: the ML-DSA seed, the
// SLH-DSA key, or a composite's seed and traditional key).
func signingKeyFromJWK(jwk map[string]any) (*signingKey, error) {
	text := func(name string) string { s, _ := jwk[name].(string); return s }
	b64 := func(name string) ([]byte, error) {
		value := text(name)
		if value == "" {
			return nil, fmt.Errorf("the JWK has no %s", name)
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
		if err != nil {
			return nil, fmt.Errorf("the JWK's %s is not base64url", name)
		}
		return raw, nil
	}
	switch text("kty") {
	case "RSA":
		parts := map[string]*big.Int{}
		for _, name := range []string{"n", "e", "d", "p", "q"} {
			raw, err := b64(name)
			if err != nil {
				return nil, err
			}
			parts[name] = new(big.Int).SetBytes(raw)
		}
		if !parts["e"].IsInt64() || parts["e"].Int64() < 3 || parts["e"].Int64() > 1<<31-1 {
			return nil, errors.New("the RSA JWK's e is not a usable exponent")
		}
		key := &rsa.PrivateKey{
			PublicKey: rsa.PublicKey{N: parts["n"], E: int(parts["e"].Int64())},
			D:         parts["d"],
			Primes:    []*big.Int{parts["p"], parts["q"]},
		}
		if err := key.Validate(); err != nil {
			return nil, fmt.Errorf("the RSA JWK is not a valid key: %w", err)
		}
		key.Precompute()
		return signingKeyFromRSA(key)
	case "EC":
		d, err := b64("d")
		if err != nil {
			return nil, err
		}
		var key *signingKey
		switch text("crv") {
		case "secp256k1":
			der, _ := asn1.Marshal(sec1Key{Version: 1, PrivateKey: d})
			key, err = signingKeyFromSEC1(der, oidSecp256k1)
		case "P-256", "P-384", "P-521":
			curve := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}[text("crv")]
			if len(d) != (curve.Params().BitSize+7)/8 {
				return nil, fmt.Errorf("the %s JWK's d has the wrong length", text("crv"))
			}
			var ec *ecdsa.PrivateKey
			ec, err = ecdsaFromScalar(curve, d)
			key = &signingKey{kind: keyKindEC, ec: ec}
		default:
			return nil, fmt.Errorf("the EC curve %q is not one the library signs with (P-256, P-384, P-521, secp256k1)", text("crv"))
		}
		if err != nil {
			return nil, err
		}
		if !jwkPublicMatches(key, jwk) {
			return nil, errors.New("the EC JWK's x and y are not the public half of its d")
		}
		return key, nil
	case "OKP":
		d, err := b64("d")
		if err != nil {
			return nil, err
		}
		var key *signingKey
		switch text("crv") {
		case "Ed25519":
			if len(d) != ed25519.SeedSize {
				return nil, errors.New("an Ed25519 JWK's d is 32 octets")
			}
			key = &signingKey{kind: keyKindEd25519, ed: ed25519.NewKeyFromSeed(d)}
		case "Ed448":
			if len(d) != ed448.SeedSize {
				return nil, errors.New("an Ed448 JWK's d is 57 octets")
			}
			key = &signingKey{kind: keyKindEd448, ed448: ed448.NewKeyFromSeed(d)}
		case "X25519", "X448":
			return nil, errors.New("an X25519 or X448 key is a key-agreement key; it cannot sign")
		default:
			return nil, fmt.Errorf("the OKP curve %q is not one the library signs with (Ed25519, Ed448)", text("crv"))
		}
		if !jwkPublicMatches(key, jwk) {
			return nil, errors.New("the OKP JWK's x is not the public half of its d")
		}
		return key, nil
	case "AKP":
		alg := text("alg")
		if alg == "" {
			return nil, errors.New("an AKP key must carry alg (RFC 9964)")
		}
		if _, ok := akpSpecs[alg]; !ok {
			return nil, fmt.Errorf("an AKP key for %s is not one the library signs with", alg)
		}
		priv, err := b64("priv")
		if err != nil {
			return nil, err
		}
		var pub []byte
		if text("pub") != "" {
			if pub, err = b64("pub"); err != nil {
				return nil, err
			}
		}
		return newAKPSigningKey(alg, priv, pub)
	case "":
		return nil, errors.New("the JWK has no kty")
	default:
		return nil, fmt.Errorf("a %s JWK is not a key the library signs with", text("kty"))
	}
}

// jwkPublicMatches checks the public members a private JWK carries, if any.
func jwkPublicMatches(key *signingKey, jwk map[string]any) bool {
	own := key.publicJWK()
	for _, name := range []string{"x", "y"} {
		if given, ok := jwk[name].(string); ok && given != "" && given != own[name] {
			return false
		}
	}
	return true
}

// parseSigningKey reads a private key from PEM text or from a JWK (JSON).
func parseSigningKey(text string) (*signingKey, error) {
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") {
		var jwk map[string]any
		if err := json.Unmarshal([]byte(trimmed), &jwk); err != nil {
			return nil, errors.New("the private key is neither PEM nor a JWK")
		}
		if keys, ok := jwk["keys"].([]any); ok {
			if len(keys) != 1 {
				return nil, errors.New("a JWK Set must hold exactly one private key")
			}
			jwk, _ = keys[0].(map[string]any)
		}
		return signingKeyFromJWK(jwk)
	}
	return parseSigningKeyPEM(text)
}

// algorithms are the JWS algorithms the key can sign, the default first.
func (k *signingKey) algorithms() []string {
	switch k.kind {
	case keyKindRSA:
		return []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}
	case keyKindEC:
		switch k.ec.Curve {
		case elliptic.P384():
			return []string{"ES384"}
		case elliptic.P521():
			return []string{"ES512"}
		}
		return []string{"ES256"}
	case keyKindSecp256k1:
		return []string{"ES256K"}
	case keyKindEd25519, keyKindEd448:
		return []string{"EdDSA"}
	case keyKindAKP:
		return []string{k.akp.alg}
	}
	return nil
}

// defaultAlg is the algorithm the key signs with when none is chosen.
func (k *signingKey) defaultAlg() string { return k.algorithms()[0] }

// fits reports whether the key can sign alg.
func (k *signingKey) fits(alg string) bool {
	for _, own := range k.algorithms() {
		if own == alg {
			return true
		}
	}
	return false
}

// describe names the key for error messages.
func (k *signingKey) describe() string {
	switch k.kind {
	case keyKindRSA:
		return fmt.Sprintf("RSA-%d", k.rsa.N.BitLen())
	case keyKindEC:
		return "EC " + k.ec.Curve.Params().Name
	case keyKindAKP:
		return k.akp.alg
	}
	return k.kind
}

// chooseAlg returns alg when the key can sign it (and, when advertised is not
// nil, the server lists it), or the key's default when alg is empty.
func (k *signingKey) chooseAlg(alg string, advertised []string) (string, error) {
	if alg == "" {
		alg = k.defaultAlg()
		if advertised != nil && !containsText(advertised, alg) {
			for _, other := range k.algorithms() {
				if containsText(advertised, other) {
					alg = other
					break
				}
			}
		}
	}
	if !k.fits(alg) {
		return "", fmt.Errorf("a %s key cannot sign %s (it signs %s)", k.describe(), alg, strings.Join(k.algorithms(), ", "))
	}
	if advertised != nil && !containsText(advertised, alg) {
		return "", fmt.Errorf("the server does not accept %s (it lists %s)", alg, strings.Join(advertised, ", "))
	}
	return alg, nil
}

func containsText(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func jwsHash(alg string) crypto.Hash {
	switch alg[len(alg)-3:] {
	case "384":
		return crypto.SHA384
	case "512":
		return crypto.SHA512
	}
	return crypto.SHA256
}

// sign makes the JWS signature of msg with alg (RFC 7515 section 5.1 signing
// input) through the JOSE provider (joseprovider.go): jwx's signer for a
// standard row (RSASSA-PKCS1-v1_5, RSASSA-PSS, ECDSA as fixed-width r || s,
// ES256K, Ed25519, ML-DSA pure with an empty context), the iya signer
// registered with jwx for SLH-DSA and the composites (both halves over M'),
// and Ed448, which jwx cannot take, here.
func (k *signingKey) sign(alg string, msg []byte) ([]byte, error) {
	if !k.fits(alg) {
		return nil, fmt.Errorf("a %s key cannot sign %s", k.describe(), alg)
	}
	switch k.kind {
	case keyKindRSA:
		return joseSignInput(alg, k.rsa, msg)
	case keyKindEC:
		return joseSignInput(alg, k.ec, msg)
	case keyKindSecp256k1:
		return joseSignInput(alg, k.k1.ToECDSA(), msg)
	case keyKindEd25519:
		return joseSignInput(alg, k.ed, msg)
	case keyKindEd448:
		return ed448.Sign(k.ed448, msg, ""), nil
	case keyKindAKP:
		if jwsProviderOf(alg, "") == joseStandard {
			return joseSignInput(alg, k.akp.mldsa, msg)
		}
		return joseSignInput(alg, k.akp, msg)
	}
	return nil, errors.New("the key cannot sign")
}

func signECDSARaw(key *ecdsa.PrivateKey, digest []byte) ([]byte, error) {
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		return nil, err
	}
	size := (key.Curve.Params().BitSize + 7) / 8
	out := make([]byte, 2*size)
	r.FillBytes(out[:size])
	s.FillBytes(out[size:])
	return out, nil
}

// Public and Sign make an AKP key the crypto.Signer the iya JWS signer
// registered with jwx takes (joseprovider.go). Sign signs msg itself.
func (a *akpPrivate) Public() crypto.PublicKey {
	return &akpPublicKey{Alg: a.alg, Pub: a.pub}
}

func (a *akpPrivate) Sign(_ io.Reader, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
	return a.sign(msg)
}

func (a *akpPrivate) sign(msg []byte) ([]byte, error) {
	if a.slh != nil {
		return slhdsa.SignRandomized(a.slh, rand.Reader, slhdsa.NewMessage(msg), nil)
	}
	if a.spec.trad == "" {
		return a.mldsa.Sign(rand.Reader, msg, &mldsa.Options{})
	}
	m := compositeMessage(a.spec, msg)
	first, err := a.mldsa.Sign(rand.Reader, m, &mldsa.Options{Context: a.spec.label})
	if err != nil {
		return nil, err
	}
	var second []byte
	switch a.spec.trad {
	case tradEd25519:
		second = ed25519.Sign(a.ed, m)
	case tradEd448:
		second = ed448.Sign(a.ed448, m, "")
	case tradP256:
		second, err = ecdsa.SignASN1(rand.Reader, a.ec, sigSum256(m))
	case tradP384:
		digest := sha512.Sum384(m)
		second, err = ecdsa.SignASN1(rand.Reader, a.ec, digest[:])
	}
	if err != nil {
		return nil, err
	}
	return append(first, second...), nil
}

// publicJWK is the key's public JWK (no alg, kid or use): RSA n and e; EC
// crv, x and y; OKP crv and x; AKP alg and pub.
func (k *signingKey) publicJWK() map[string]string {
	enc := base64.RawURLEncoding.EncodeToString
	switch k.kind {
	case keyKindRSA:
		return map[string]string{"kty": "RSA", "n": enc(k.rsa.N.Bytes()), "e": enc(big.NewInt(int64(k.rsa.E)).Bytes())}
	case keyKindEC:
		point, _ := k.ec.PublicKey.Bytes()
		size := (len(point) - 1) / 2
		return map[string]string{"kty": "EC", "crv": k.ec.Curve.Params().Name, "x": enc(point[1 : 1+size]), "y": enc(point[1+size:])}
	case keyKindSecp256k1:
		point := k.k1.PubKey().SerializeUncompressed()
		return map[string]string{"kty": "EC", "crv": "secp256k1", "x": enc(point[1:33]), "y": enc(point[33:])}
	case keyKindEd25519:
		return map[string]string{"kty": "OKP", "crv": "Ed25519", "x": enc(k.ed.Public().(ed25519.PublicKey))}
	case keyKindEd448:
		return map[string]string{"kty": "OKP", "crv": "Ed448", "x": enc(k.ed448.Public().(ed448.PublicKey))}
	case keyKindAKP:
		return map[string]string{"kty": "AKP", "alg": k.akp.alg, "pub": enc(k.akp.pub)}
	}
	return nil
}

// thumbprint is the RFC 7638 SHA-256 thumbprint, base64url: the required
// members in lexicographic order (AKP: alg, kty, pub).
func (k *signingKey) thumbprint() string {
	jwk := k.publicJWK()
	var canonical string
	switch jwk["kty"] {
	case "RSA":
		canonical = `{"e":"` + jwk["e"] + `","kty":"RSA","n":"` + jwk["n"] + `"}`
	case "EC":
		canonical = `{"crv":"` + jwk["crv"] + `","kty":"EC","x":"` + jwk["x"] + `","y":"` + jwk["y"] + `"}`
	case "OKP":
		canonical = `{"crv":"` + jwk["crv"] + `","kty":"OKP","x":"` + jwk["x"] + `"}`
	case "AKP":
		canonical = `{"alg":"` + jwk["alg"] + `","kty":"AKP","pub":"` + jwk["pub"] + `"}`
	}
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// goKey is the standard-library key where one exists (RSA, P-256/384/521,
// Ed25519), for TLS and certificates; nil otherwise.
func (k *signingKey) goKey() crypto.Signer {
	switch k.kind {
	case keyKindRSA:
		return k.rsa
	case keyKindEC:
		return k.ec
	case keyKindEd25519:
		return k.ed
	}
	return nil
}

// private is the key object itself, for callers that hold "any".
func (k *signingKey) private() any {
	switch k.kind {
	case keyKindRSA:
		return k.rsa
	case keyKindEC:
		return k.ec
	case keyKindSecp256k1:
		return k.k1
	case keyKindEd25519:
		return k.ed
	case keyKindEd448:
		return k.ed448
	case keyKindAKP:
		return k.akp
	}
	return nil
}

func marshalSEC1(key *ecdsa.PrivateKey, curveOID asn1.ObjectIdentifier) ([]byte, error) {
	size := (key.Curve.Params().BitSize + 7) / 8
	d, err := key.Bytes()
	if err != nil || len(d) != size {
		return nil, errors.New("the EC private key cannot be encoded")
	}
	return asn1.Marshal(sec1Key{Version: 1, PrivateKey: d, NamedCurveOID: curveOID})
}

// pkcs8 encodes the key as PKCS #8 (the forms parseSigningKeyPEM reads).
func (k *signingKey) pkcs8() ([]byte, error) {
	wrap := func(oid asn1.ObjectIdentifier, params []byte, priv []byte) ([]byte, error) {
		algo := pkix.AlgorithmIdentifier{Algorithm: oid}
		if params != nil {
			algo.Parameters = asn1.RawValue{FullBytes: params}
		}
		return asn1.Marshal(pkcs8Key{Version: 0, Algo: algo, PrivateKey: priv})
	}
	switch k.kind {
	case keyKindRSA, keyKindEC, keyKindEd25519:
		return x509.MarshalPKCS8PrivateKey(k.goKey())
	case keyKindSecp256k1:
		params, _ := asn1.Marshal(oidSecp256k1)
		d := k.k1.Key.Bytes()
		inner, err := asn1.Marshal(sec1Key{Version: 1, PrivateKey: d[:]})
		if err != nil {
			return nil, err
		}
		return wrap(oidECPublicKey, params, inner)
	case keyKindEd448:
		inner, err := asn1.Marshal(k.ed448.Seed())
		if err != nil {
			return nil, err
		}
		return wrap(oidEd448, nil, inner)
	case keyKindAKP:
		oid, ok := akpOIDOf(k.akp.alg)
		if !ok {
			return nil, errors.New("no OID for " + k.akp.alg)
		}
		switch {
		case k.akp.slh != nil:
			return wrap(oid, nil, k.akp.seed)
		case k.akp.spec.trad == "":
			// RFC 9881 seed-only form: [0] IMPLICIT OCTET STRING (SIZE (32)).
			seed, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: k.akp.seed})
			if err != nil {
				return nil, err
			}
			return wrap(oid, nil, seed)
		default:
			return wrap(oid, nil, append(append([]byte(nil), k.akp.seed...), k.akp.trad...))
		}
	}
	return nil, errors.New("the key cannot be encoded")
}

// privatePEM is the key as a PEM "PRIVATE KEY".
func (k *signingKey) privatePEM() (string, error) {
	der, err := k.pkcs8()
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// privateJWK is the key as a private JWK (AKP priv: the ML-DSA seed, the
// SLH-DSA key, or a composite's seed and traditional key).
func (k *signingKey) privateJWK() map[string]string {
	enc := base64.RawURLEncoding.EncodeToString
	jwk := k.publicJWK()
	switch k.kind {
	case keyKindRSA:
		jwk["d"] = enc(k.rsa.D.Bytes())
		jwk["p"] = enc(k.rsa.Primes[0].Bytes())
		jwk["q"] = enc(k.rsa.Primes[1].Bytes())
		jwk["dp"] = enc(k.rsa.Precomputed.Dp.Bytes())
		jwk["dq"] = enc(k.rsa.Precomputed.Dq.Bytes())
		jwk["qi"] = enc(k.rsa.Precomputed.Qinv.Bytes())
	case keyKindEC:
		d, _ := k.ec.Bytes()
		jwk["d"] = enc(d)
	case keyKindSecp256k1:
		d := k.k1.Key.Bytes()
		jwk["d"] = enc(d[:])
	case keyKindEd25519:
		jwk["d"] = enc(k.ed.Seed())
	case keyKindEd448:
		jwk["d"] = enc(k.ed448.Seed())
	case keyKindAKP:
		jwk["priv"] = enc(append(append([]byte(nil), k.akp.seed...), k.akp.trad...))
	}
	return jwk
}

// generateSigningKey makes a new key for alg: RSA-3072 for RS*/PS*, the
// curve of ES*, Ed25519 for EdDSA (Ed448 for "EdDSA/Ed448"), or the AKP key.
func generateSigningKey(alg string) (*signingKey, error) {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		key, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return nil, err
		}
		return signingKeyFromRSA(key)
	case "ES256", "ES384", "ES512":
		curve := map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521()}[alg]
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, err
		}
		return &signingKey{kind: keyKindEC, ec: key}, nil
	case "ES256K":
		key, err := secp256k1.GeneratePrivateKey()
		if err != nil {
			return nil, err
		}
		return &signingKey{kind: keyKindSecp256k1, k1: key}, nil
	case "EdDSA", "EdDSA/Ed25519":
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return &signingKey{kind: keyKindEd25519, ed: key}, nil
	case "EdDSA/Ed448":
		_, key, err := ed448.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return &signingKey{kind: keyKindEd448, ed448: key}, nil
	}
	spec, ok := akpSpecs[alg]
	if !ok {
		return nil, fmt.Errorf("no key can be generated for %s", alg)
	}
	var priv []byte
	switch {
	case spec.slh != 0:
		_, key, err := slhdsa.GenerateKey(rand.Reader, spec.slh)
		if err != nil {
			return nil, err
		}
		priv, _ = key.MarshalBinary()
	default:
		priv = make([]byte, mldsa.PrivateKeySize)
		if _, err := rand.Read(priv); err != nil {
			return nil, err
		}
		switch spec.trad {
		case tradEd25519:
			trad := make([]byte, ed25519.SeedSize)
			_, _ = rand.Read(trad)
			priv = append(priv, trad...)
		case tradEd448:
			trad := make([]byte, ed448.SeedSize)
			_, _ = rand.Read(trad)
			priv = append(priv, trad...)
		case tradP256, tradP384:
			curve := elliptic.P256()
			if spec.trad == tradP384 {
				curve = elliptic.P384()
			}
			ec, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				return nil, err
			}
			trad, err := marshalSEC1(ec, nil)
			if err != nil {
				return nil, err
			}
			priv = append(priv, trad...)
		}
	}
	return newAKPSigningKey(alg, priv, nil)
}

// offeredSigningAlgs are the JWS algorithms the library signs with, given
// a key of the right type.
var offeredSigningAlgs = []string{
	"RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
	"ES256", "ES384", "ES512", "ES256K", "EdDSA",
	"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
	"ML-DSA-44-ES256", "ML-DSA-65-ES256", "ML-DSA-65-ES384", "ML-DSA-87-ES384",
	"ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed448",
}

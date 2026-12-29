// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

// The signature algorithms beyond RSA, P-256/384/521 and Ed25519: ES256K
// (RFC 8812), EdDSA on Ed448 (RFC 8037, RFC 8032), ML-DSA (FIPS 204,
// RFC 9964), SLH-DSA (FIPS 205) and composite ML-DSA
// (draft-ietf-jose-pq-composite-sigs-03 and -07, RFC 10073's message
// representative). ML-DSA is Go's own crypto/mldsa; Ed448, SLH-DSA and
// secp256k1 are not in the standard library and come from
// github.com/cloudflare/circl and github.com/decred/dcrd/dcrec/secp256k1.
// This is the iya provider's arithmetic (joseprovider.go); the classic JWS
// algorithms other than ES256K are verified by jwx.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"errors"
	"math/big"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	secp256k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// akpPublicKey is a public key of the JOSE key type AKP (RFC 9964): an
// ML-DSA, SLH-DSA or composite ML-DSA key, bound to the one algorithm its
// JWK names.
type akpPublicKey struct {
	Alg string
	Pub []byte
}

// VerifyJOSE is the iya JWS verifier's check (joseprovider.go): the
// signature over msg under alg, with the key bound to alg.
func (k *akpPublicKey) VerifyJOSE(alg string, msg, sig []byte) bool {
	return verifyAKP(k, alg, msg, sig)
}

// ed448PublicKey is an Ed448 public key (RFC 8032, 57 octets).
type ed448PublicKey []byte

// secp256k1PublicKey is a secp256k1 public key (RFC 8812, ES256K).
type secp256k1PublicKey struct{ key *secp256k1.PublicKey }

// VerifyJOSE is the iya JWS verifier's check for ES256K (joseprovider.go).
func (k *secp256k1PublicKey) VerifyJOSE(alg string, msg, sig []byte) bool {
	return alg == "ES256K" && verifyES256K(k, msg, sig)
}

type mldsaSet struct {
	params    func() mldsa.Parameters
	publicLen int
	sigLen    int
}

var (
	mldsa44 = mldsaSet{mldsa.MLDSA44, 1312, 2420}
	mldsa65 = mldsaSet{mldsa.MLDSA65, 1952, 3309}
	mldsa87 = mldsaSet{mldsa.MLDSA87, 2592, 4627}
)

// The traditional half of a composite.
const (
	tradP256    = "P-256"
	tradP384    = "P-384"
	tradEd25519 = "Ed25519"
	tradEd448   = "Ed448"
)

type akpSpec struct {
	mldsa *mldsaSet
	slh   slhdsa.ID
	trad  string
	label string
	ph    func([]byte) []byte
}

func sigSum256(m []byte) []byte  { s := sha256.Sum256(m); return s[:] }
func sigSum512(m []byte) []byte  { s := sha512.Sum512(m); return s[:] }
func sigShake64(m []byte) []byte { return sha3.SumSHAKE256(m, 64) }

var akpSpecs = map[string]akpSpec{
	"ML-DSA-44":          {mldsa: &mldsa44},
	"ML-DSA-65":          {mldsa: &mldsa65},
	"ML-DSA-87":          {mldsa: &mldsa87},
	"SLH-DSA-SHA2-128s":  {slh: slhdsa.SHA2_128s},
	"SLH-DSA-SHAKE-128s": {slh: slhdsa.SHAKE_128s},
	"ML-DSA-44-ES256":    {mldsa: &mldsa44, trad: tradP256, label: "COMPSIG-MLDSA44-ECDSA-P256-SHA256", ph: sigSum256},
	"ML-DSA-65-ES256":    {mldsa: &mldsa65, trad: tradP256, label: "COMPSIG-MLDSA65-ECDSA-P256-SHA512", ph: sigSum512},
	"ML-DSA-65-ES384":    {mldsa: &mldsa65, trad: tradP384, label: "COMPSIG-MLDSA65-ECDSA-P384-SHA512", ph: sigSum512},
	"ML-DSA-87-ES384":    {mldsa: &mldsa87, trad: tradP384, label: "COMPSIG-MLDSA87-ECDSA-P384-SHA512", ph: sigSum512},
	"ML-DSA-44-Ed25519":  {mldsa: &mldsa44, trad: tradEd25519, label: "COMPSIG-MLDSA44-Ed25519-SHA512", ph: sigSum512},
	"ML-DSA-65-Ed25519":  {mldsa: &mldsa65, trad: tradEd25519, label: "COMPSIG-MLDSA65-Ed25519-SHA512", ph: sigSum512},
	"ML-DSA-87-Ed448":    {mldsa: &mldsa87, trad: tradEd448, label: "COMPSIG-MLDSA87-Ed448-SHAKE256", ph: sigShake64},
}

// compositePrefix is the RFC 10073 / draft-ietf-jose-pq-composite-sigs prefix.
const compositePrefix = "CompositeAlgorithmSignatures2025"

// isAKPAlg reports whether alg is verified with an AKP key.
func isAKPAlg(alg string) bool {
	_, ok := akpSpecs[alg]
	return ok
}

func jwkText(v any) string {
	s, _ := v.(string)
	return s
}

func strictB64URL(s string) ([]byte, error) {
	return joseDecode(s)
}

// jwkFitsAlg reports whether a JWK may verify alg: the key type, the curve
// and, for an AKP key, the algorithm the key is bound to (RFC 8725 3.1).
func jwkFitsAlg(alg string, jwk map[string]any) bool {
	kty := jwkText(jwk["kty"])
	crv := jwkText(jwk["crv"])
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		return kty == "RSA"
	case "HS256", "HS384", "HS512":
		return kty == "oct"
	case "ES256":
		return kty == "EC" && crv == "P-256"
	case "ES384":
		return kty == "EC" && crv == "P-384"
	case "ES512":
		return kty == "EC" && crv == "P-521"
	case "ES256K":
		return kty == "EC" && crv == "secp256k1"
	case "EdDSA":
		return kty == "OKP" && (crv == "Ed25519" || crv == "Ed448")
	case "Ed25519":
		return kty == "OKP" && crv == "Ed25519"
	}
	if isAKPAlg(alg) {
		return kty == "AKP" && jwkText(jwk["alg"]) == alg
	}
	return false
}

// akpFromJWK reads an AKP JWK. Its alg is required and its pub must have the
// length the algorithm defines.
func akpFromJWK(jwk map[string]any) (*akpPublicKey, error) {
	alg := jwkText(jwk["alg"])
	spec, ok := akpSpecs[alg]
	if !ok {
		if alg == "" {
			return nil, errors.New("an AKP key without alg")
		}
		return nil, errors.New("an AKP key for " + alg + ", which is not supported")
	}
	pub, err := strictB64URL(jwkText(jwk["pub"]))
	if err != nil {
		return nil, errors.New("the AKP key's pub is not base64url")
	}
	if !spec.publicLengthOK(len(pub)) {
		return nil, errors.New("the AKP key's pub has the wrong length for " + alg)
	}
	return &akpPublicKey{Alg: alg, Pub: pub}, nil
}

func (s akpSpec) tradPublicLengths() []int {
	switch s.trad {
	case tradP256:
		return []int{64, 65}
	case tradP384:
		return []int{96, 97}
	case tradEd25519:
		return []int{ed25519.PublicKeySize}
	case tradEd448:
		return []int{ed448.PublicKeySize}
	}
	return []int{0}
}

func (s akpSpec) publicLengthOK(n int) bool {
	if s.slh != 0 {
		return n == 32
	}
	for _, t := range s.tradPublicLengths() {
		if n == s.mldsa.publicLen+t {
			return true
		}
	}
	return false
}

// ed448FromX reads the x of an OKP Ed448 JWK.
func ed448FromX(x []byte) (ed448PublicKey, error) {
	if len(x) != ed448.PublicKeySize {
		return nil, errors.New("an Ed448 key is 57 octets")
	}
	return ed448PublicKey(append([]byte(nil), x...)), nil
}

// secp256k1FromXY reads the x and y of an EC secp256k1 JWK; the point must be
// on the curve.
func secp256k1FromXY(x, y []byte) (*secp256k1PublicKey, error) {
	if len(x) != 32 || len(y) != 32 {
		return nil, errors.New("a secp256k1 coordinate is 32 octets")
	}
	point := append(append([]byte{0x04}, x...), y...)
	key, err := secp256k1.ParsePubKey(point)
	if err != nil {
		return nil, errors.New("the secp256k1 point is not on the curve")
	}
	return &secp256k1PublicKey{key: key}, nil
}

// verifyEd448 is PureEdDSA on Ed448 with an empty context.
func verifyEd448(pub ed448PublicKey, msg, sig []byte) bool {
	if len(pub) != ed448.PublicKeySize || len(sig) != ed448.SignatureSize {
		return false
	}
	return ed448.Verify(ed448.PublicKey(pub), msg, sig, "")
}

// verifyES256K checks a 64-octet r || s ECDSA signature over SHA-256(msg).
func verifyES256K(pub *secp256k1PublicKey, msg, sig []byte) bool {
	if pub == nil || pub.key == nil || len(sig) != 64 {
		return false
	}
	var r, s secp256k1.ModNScalar
	if overflow := r.SetByteSlice(sig[:32]); overflow || r.IsZero() {
		return false
	}
	if overflow := s.SetByteSlice(sig[32:]); overflow || s.IsZero() {
		return false
	}
	digest := sha256.Sum256(msg)
	return secp256k1ecdsa.NewSignature(&r, &s).Verify(digest[:], pub.key)
}

// verifyAKP checks an ML-DSA, SLH-DSA or composite signature. The key must be
// bound to alg. A wrong length is a failed verification.
func verifyAKP(pub *akpPublicKey, alg string, msg, sig []byte) bool {
	if pub == nil || pub.Alg != alg {
		return false
	}
	spec, ok := akpSpecs[alg]
	if !ok || !spec.publicLengthOK(len(pub.Pub)) {
		return false
	}
	if spec.slh != 0 {
		return verifySLHDSA(spec.slh, pub.Pub, msg, sig)
	}
	if spec.trad == "" {
		return verifyMLDSA(*spec.mldsa, pub.Pub, msg, sig, "")
	}
	return verifyComposite(spec, pub.Pub, msg, sig)
}

// verifyMLDSA is pure ML-DSA (FIPS 204 Algorithm 3) with the given context.
func verifyMLDSA(set mldsaSet, pub, msg, sig []byte, context string) bool {
	if len(pub) != set.publicLen || len(sig) != set.sigLen {
		return false
	}
	key, err := mldsa.NewPublicKey(set.params(), pub)
	if err != nil {
		return false
	}
	return mldsa.Verify(key, msg, sig, &mldsa.Options{Context: context}) == nil
}

// verifySLHDSA is pure SLH-DSA (FIPS 205 slh_verify) with an empty context.
func verifySLHDSA(id slhdsa.ID, pub, msg, sig []byte) bool {
	if len(pub) != 32 || len(sig) != 7856 {
		return false
	}
	key := slhdsa.PublicKey{ID: id}
	if err := key.UnmarshalBinary(pub); err != nil {
		return false
	}
	return slhdsa.Verify(&key, slhdsa.NewMessage(msg), sig, nil)
}

// compositeMessageFor is M' = Prefix || Label || 0x00 || PH(M): the message
// representative both halves of a composite signature sign.
func compositeMessageFor(alg string, msg []byte) []byte {
	spec, ok := akpSpecs[alg]
	if !ok || spec.trad == "" {
		return nil
	}
	return compositeMessage(spec, msg)
}

func compositeMessage(spec akpSpec, msg []byte) []byte {
	out := make([]byte, 0, len(compositePrefix)+len(spec.label)+1+64)
	out = append(out, compositePrefix...)
	out = append(out, spec.label...)
	out = append(out, 0x00)
	return append(out, spec.ph(msg)...)
}

func verifyComposite(spec akpSpec, pub, msg, sig []byte) bool {
	set := *spec.mldsa
	if len(sig) <= set.sigLen {
		return false
	}
	tradPub, tradSig := pub[set.publicLen:], sig[set.sigLen:]
	switch spec.trad {
	case tradEd25519:
		if len(tradSig) != ed25519.SignatureSize {
			return false
		}
	case tradEd448:
		if len(tradSig) != ed448.SignatureSize {
			return false
		}
	default:
		field := 32
		if spec.trad == tradP384 {
			field = 48
		}
		if len(tradSig) < 8 || len(tradSig) > 2*field+8 {
			return false
		}
	}
	m := compositeMessage(spec, msg)
	// Both halves must verify; neither alone is enough.
	mldsaOK := verifyMLDSA(set, pub[:set.publicLen], m, sig[:set.sigLen], spec.label)
	tradOK := false
	switch spec.trad {
	case tradEd25519:
		tradOK = ed25519.Verify(ed25519.PublicKey(tradPub), m, tradSig)
	case tradEd448:
		tradOK = verifyEd448(ed448PublicKey(tradPub), m, tradSig)
	case tradP256:
		tradOK = verifyCompositeECDSA(elliptic.P256(), 32, tradPub, sigSum256(m), tradSig)
	case tradP384:
		d := sha512.Sum384(m)
		tradOK = verifyCompositeECDSA(elliptic.P384(), 48, tradPub, d[:], tradSig)
	}
	return mldsaOK && tradOK
}

// verifyCompositeECDSA takes the -07 (0x04 || x || y, DER) or -03 (x || y,
// r || s) form of the ECDSA half: DER first, then raw for a value exactly
// 2 * field octets long.
func verifyCompositeECDSA(curve elliptic.Curve, field int, point, digest, sig []byte) bool {
	switch len(point) {
	case 2 * field:
		point = append([]byte{0x04}, point...)
	case 2*field + 1:
		if point[0] != 0x04 {
			return false
		}
	default:
		return false
	}
	key, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return false
	}
	if ecdsa.VerifyASN1(key, digest, sig) {
		return true
	}
	return len(sig) == 2*field && verifyECDSARaw(key, digest, sig)
}

// verifyECDSARaw checks a fixed-width r || s ECDSA signature over a digest.
func verifyECDSARaw(key *ecdsa.PublicKey, digest, sig []byte) bool {
	field := (key.Curve.Params().BitSize + 7) / 8
	if len(sig) != 2*field {
		return false
	}
	r := new(big.Int).SetBytes(sig[:field])
	s := new(big.Int).SetBytes(sig[field:])
	return ecdsa.Verify(key, digest, r, s)
}

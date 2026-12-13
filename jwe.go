// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

// JWE decryption (RFC 7516) of what iya-sts encrypts to a client
// (sig-interop-vectors OUTBOUND_SPEC.md section 8): RSA-OAEP-256; ECDH-ES and
// ECDH-ES+A128KW/A192KW/A256KW (RFC 7518 4.6); ML-KEM-512/768/1024 direct and
// ML-KEM-512+A128KW, ML-KEM-768+A192KW, ML-KEM-1024+A256KW
// (draft-ietf-jose-pqc-kem-05, KMAC256 key derivation); and HPKE
// (draft-ietf-jose-hpke-encrypt-22) HPKE-0 to HPKE-16 Integrated and
// HPKE-n-KE. Content: A128GCM, A192GCM, A256GCM; A128CBC-HS256,
// A192CBC-HS384 and A256CBC-HS512 only when allowCbcJwe is on. Every
// cryptographic failure is the same error (errJWEDecrypt).
//
// Go's crypto/hpke provides DHKEM(P-256/384/521, X25519), ML-KEM-768/1024 and
// the MLKEM768-X25519 (X-Wing), MLKEM768-P256 and MLKEM1024-P384 hybrids with
// the SHAKE256 KDF. ML-KEM-512 (HPKE-14 and the JOSE ML-KEM-512 algorithms)
// uses github.com/cloudflare/circl's FIPS 203 ML-KEM-512 with the one-stage
// SHAKE256 key schedule of draft-ietf-hpke-pq written here; DHKEM(X448)
// (HPKE-5, HPKE-6) is circl's HPKE.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"strings"

	"github.com/cloudflare/circl/dh/x448"
	circlhpke "github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
)

// errJWEDecrypt is the one error for every JWE that does not decrypt: a wrong
// key, a bad tag, a bad key wrap, padding, or a malformed key encapsulation.
var errJWEDecrypt = errors.New("the encrypted token cannot be decrypted with this client's keys")

// jweContentEncs are the content encryptions this client decrypts; the CBC
// ones only with allowCbc.
var jweContentEncs = []string{"A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512"}

// hpkeSuite is one HPKE alg of draft-ietf-jose-hpke-encrypt-22.
type hpkeSuite struct {
	kem  uint16
	kdf  uint16
	aead uint16
}

var hpkeSuites = map[string]hpkeSuite{
	"HPKE-0":  {0x0010, 0x0001, 0x0001},
	"HPKE-1":  {0x0011, 0x0002, 0x0002},
	"HPKE-2":  {0x0012, 0x0003, 0x0002},
	"HPKE-3":  {0x0020, 0x0001, 0x0001},
	"HPKE-4":  {0x0020, 0x0001, 0x0003},
	"HPKE-5":  {0x0021, 0x0003, 0x0002},
	"HPKE-6":  {0x0021, 0x0003, 0x0003},
	"HPKE-7":  {0x0010, 0x0001, 0x0002},
	"HPKE-8":  {0x0050, 0x0011, 0x0002},
	"HPKE-9":  {0x0050, 0x0011, 0x0003},
	"HPKE-10": {0x647a, 0x0011, 0x0002},
	"HPKE-11": {0x647a, 0x0011, 0x0003},
	"HPKE-12": {0x0051, 0x0011, 0x0002},
	"HPKE-13": {0x0051, 0x0011, 0x0003},
	"HPKE-14": {0x0040, 0x0011, 0x0001},
	"HPKE-15": {0x0041, 0x0011, 0x0002},
	"HPKE-16": {0x0042, 0x0011, 0x0002},
}

// mlkemAlgs are the JOSE ML-KEM algs: the parameter set and, for key wrap,
// the KEK length.
var mlkemAlgs = map[string]struct {
	set   int
	kwLen int
}{
	"ML-KEM-512": {512, 0}, "ML-KEM-768": {768, 0}, "ML-KEM-1024": {1024, 0},
	"ML-KEM-512+A128KW": {512, 16}, "ML-KEM-768+A192KW": {768, 24}, "ML-KEM-1024+A256KW": {1024, 32},
}

// JWEKeyManagementAlgs are the JWE alg values this client decrypts.
var JWEKeyManagementAlgs = func() []string {
	out := []string{"RSA-OAEP-256", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW",
		"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-KEM-512+A128KW", "ML-KEM-768+A192KW", "ML-KEM-1024+A256KW"}
	for i := 0; i <= 16; i++ {
		out = append(out, fmt.Sprintf("HPKE-%d", i))
		if i != 4 && i != 6 {
			out = append(out, fmt.Sprintf("HPKE-%d-KE", i))
		}
	}
	return out
}()

func isJWEAlg(alg string) bool { return containsString(JWEKeyManagementAlgs, alg) }

// decryptionKey is one of the client's private encryption keys, as a JWK.
type decryptionKey struct {
	jwk map[string]any
	kid string
	alg string
	kty string
	crv string
}

func jwkBytes(jwk map[string]any, name string) ([]byte, error) {
	text, _ := jwk[name].(string)
	if text == "" {
		return nil, fmt.Errorf("the key has no %s", name)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil {
		return nil, fmt.Errorf("the key's %s is not base64url", name)
	}
	return raw, nil
}

// newDecryptionKey checks a private encryption JWK: use enc (or none), RSA of
// 2048 bits or more, EC P-256/384/521, OKP X25519/X448, or AKP whose alg is
// the one JWE alg it serves.
func newDecryptionKey(jwk map[string]any) (*decryptionKey, error) {
	key := &decryptionKey{jwk: jwk, kid: sprint(jwk["kid"]), alg: sprint(jwk["alg"]), kty: sprint(jwk["kty"]), crv: sprint(jwk["crv"])}
	if use := sprint(jwk["use"]); use != "" && use != "enc" {
		return nil, fmt.Errorf("the encryption key %s has use %q, not enc", key.kid, use)
	}
	if key.alg != "" && !isJWEAlg(key.alg) {
		return nil, fmt.Errorf("the encryption key %s names alg %s, which this client does not decrypt", key.kid, key.alg)
	}
	switch key.kty {
	case "RSA":
		priv, err := rsaPrivateFromJWK(jwk)
		if err != nil {
			return nil, err
		}
		if priv.N.BitLen() < minRSABits {
			return nil, fmt.Errorf("the RSA encryption key %s has %d bits; at least %d are required", key.kid, priv.N.BitLen(), minRSABits)
		}
	case "EC":
		if _, err := ecdhPrivateFromJWK(jwk); err != nil {
			return nil, err
		}
	case "OKP":
		if key.crv != "X25519" && key.crv != "X448" {
			return nil, fmt.Errorf("the OKP encryption key %s is %s; X25519 or X448 is required", key.kid, key.crv)
		}
		if _, err := jwkBytes(jwk, "d"); err != nil {
			return nil, err
		}
	case "AKP":
		if key.alg == "" {
			return nil, fmt.Errorf("the AKP encryption key %s has no alg", key.kid)
		}
		priv, err := jwkBytes(jwk, "priv")
		if err != nil {
			return nil, err
		}
		want := akpEncSeedSize(key.alg)
		if want == 0 || len(priv) != want {
			return nil, fmt.Errorf("the %s key %s needs a %d-octet priv", key.alg, key.kid, want)
		}
	default:
		return nil, fmt.Errorf("the encryption key %s has kty %q", key.kid, key.kty)
	}
	return key, nil
}

// akpEncSeedSize is the priv length of an AKP encryption key for alg: the
// 64-octet ML-KEM seed d || z, or the 32-octet hybrid KEM seed.
func akpEncSeedSize(alg string) int {
	if _, ok := mlkemAlgs[alg]; ok {
		return 64
	}
	suite, ok := hpkeSuites[strings.TrimSuffix(alg, "-KE")]
	if !ok {
		return 0
	}
	switch suite.kem {
	case 0x0040, 0x0041, 0x0042:
		return 64
	case 0x0050, 0x0051, 0x647a:
		return 32
	}
	return 0
}

// fits reports whether the key can open a JWE with alg (OUTBOUND_SPEC.md
// 8.1: RSA for RSA-OAEP-256, EC for ECDH-ES*, an AKP key whose alg is the JWE
// alg, EC/OKP on the suite's curve for the classical HPKE suites).
func (k *decryptionKey) fits(alg string) bool {
	if k.alg != "" && k.alg != alg {
		return false
	}
	switch {
	case alg == "RSA-OAEP-256":
		return k.kty == "RSA"
	case strings.HasPrefix(alg, "ECDH-ES"):
		return k.kty == "EC"
	}
	if _, ok := mlkemAlgs[alg]; ok {
		return k.kty == "AKP" && k.alg == alg
	}
	suite, ok := hpkeSuites[strings.TrimSuffix(alg, "-KE")]
	if !ok {
		return false
	}
	switch suite.kem {
	case 0x0010:
		return k.kty == "EC" && k.crv == "P-256"
	case 0x0011:
		return k.kty == "EC" && k.crv == "P-384"
	case 0x0012:
		return k.kty == "EC" && k.crv == "P-521"
	case 0x0020:
		return k.kty == "OKP" && k.crv == "X25519"
	case 0x0021:
		return k.kty == "OKP" && k.crv == "X448"
	}
	return k.kty == "AKP" && k.alg == alg
}

func rsaPrivateFromJWK(jwk map[string]any) (*rsa.PrivateKey, error) {
	parts := map[string]*big.Int{}
	for _, name := range []string{"n", "e", "d", "p", "q"} {
		raw, err := jwkBytes(jwk, name)
		if err != nil {
			return nil, err
		}
		parts[name] = new(big.Int).SetBytes(raw)
	}
	if !parts["e"].IsInt64() || parts["e"].Int64() < 3 || parts["e"].Int64() > 1<<31-1 {
		return nil, errors.New("the RSA key's e is not a usable exponent")
	}
	key := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: parts["n"], E: int(parts["e"].Int64())}, D: parts["d"], Primes: []*big.Int{parts["p"], parts["q"]}}
	if err := key.Validate(); err != nil {
		return nil, fmt.Errorf("the RSA key is not valid: %w", err)
	}
	key.Precompute()
	return key, nil
}

func ecdhCurve(crv string) (ecdh.Curve, int, bool) {
	switch crv {
	case "P-256":
		return ecdh.P256(), 32, true
	case "P-384":
		return ecdh.P384(), 48, true
	case "P-521":
		return ecdh.P521(), 66, true
	}
	return nil, 0, false
}

func ecdhPrivateFromJWK(jwk map[string]any) (*ecdh.PrivateKey, error) {
	curve, size, ok := ecdhCurve(sprint(jwk["crv"]))
	if !ok {
		return nil, fmt.Errorf("the EC encryption key is on %q; P-256, P-384 or P-521 is required", sprint(jwk["crv"]))
	}
	d, err := jwkBytes(jwk, "d")
	if err != nil {
		return nil, err
	}
	if len(d) != size {
		return nil, errors.New("the EC key's d has the wrong length")
	}
	return curve.NewPrivateKey(d)
}

// jweOptions are the checks the caller asks for.
type jweOptions struct {
	// AllowCBC admits A*CBC-HS* (iya-sts crypto.allowCbcJwe).
	AllowCBC bool
	// Alg and Enc, when set, are the registered pair the JWE must use.
	Alg string
	Enc string
}

// decryptJWE opens a compact JWE with one of keys and returns the plaintext
// and the protected header.
func decryptJWE(token string, keys []*decryptionKey, opts jweOptions) ([]byte, map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 5 {
		return nil, nil, errors.New("the token is not a compact JWE")
	}
	strict := base64.RawURLEncoding.Strict()
	headerRaw, err := strict.DecodeString(parts[0])
	if err != nil {
		return nil, nil, errors.New("the JWE header is not base64url")
	}
	var header map[string]any
	dec := json.NewDecoder(bytes.NewReader(headerRaw))
	if err := dec.Decode(&header); err != nil {
		return nil, nil, errors.New("the JWE header is not a JSON object")
	}
	segments := make([][]byte, 4)
	for i := 1; i < 5; i++ {
		if segments[i-1], err = strict.DecodeString(parts[i]); err != nil {
			return nil, nil, errors.New("a JWE segment is not base64url")
		}
	}
	encryptedKey, iv, ciphertext, tag := segments[0], segments[1], segments[2], segments[3]
	alg, enc := sprint(header["alg"]), sprint(header["enc"])
	if _, ok := header["zip"]; ok {
		return nil, nil, errors.New("a compressed JWE (zip) is refused")
	}
	if _, ok := header["crit"]; ok {
		return nil, nil, errors.New("the JWE header has a crit member this client does not understand")
	}
	if !isJWEAlg(alg) {
		return nil, nil, fmt.Errorf("the JWE alg %q is not one this client decrypts", alg)
	}
	if opts.Alg != "" && alg != opts.Alg {
		return nil, nil, fmt.Errorf("the JWE alg is %s, and the client registered %s", alg, opts.Alg)
	}
	suite, isHPKE := hpkeSuites[alg]
	integrated := isHPKE
	if integrated {
		if enc != "" {
			return nil, nil, errors.New("an Integrated HPKE JWE carries no enc")
		}
	} else {
		if !containsString(jweContentEncs, enc) {
			return nil, nil, fmt.Errorf("the JWE enc %q is not one this client decrypts", enc)
		}
		if strings.Contains(enc, "CBC") && !opts.AllowCBC {
			return nil, nil, fmt.Errorf("the JWE enc %s is refused (AES-CBC needs allowCbcJwe)", enc)
		}
		if opts.Enc != "" && enc != opts.Enc {
			return nil, nil, fmt.Errorf("the JWE enc is %s, and the client registered %s", enc, opts.Enc)
		}
	}
	kid := sprint(header["kid"])
	var candidates []*decryptionKey
	for _, key := range keys {
		if key.fits(alg) && (kid == "" || key.kid == "" || key.kid == kid) {
			candidates = append(candidates, key)
		}
	}
	if len(candidates) == 0 {
		return nil, nil, fmt.Errorf("this client has no encryption key for %s", alg)
	}
	aad := []byte(parts[0])
	for _, key := range candidates {
		var plaintext []byte
		var err error
		if integrated {
			if len(iv) != 0 || len(tag) != 0 {
				return nil, nil, errJWEDecrypt
			}
			plaintext, err = hpkeOpen(key, alg, suite, encryptedKey, nil, aad, ciphertext)
		} else {
			var cek []byte
			cek, err = unwrapCEK(key, alg, enc, header, encryptedKey)
			if err == nil {
				plaintext, err = decryptContent(enc, cek, iv, ciphertext, tag, aad)
			}
		}
		if err == nil {
			return plaintext, header, nil
		}
	}
	return nil, nil, errJWEDecrypt
}

// cekLen is the CEK length of enc: 16/24/32 for GCM, 32/48/64 for CBC-HMAC.
func cekLen(enc string) int {
	switch enc {
	case "A128GCM":
		return 16
	case "A192GCM":
		return 24
	case "A256GCM", "A128CBC-HS256":
		return 32
	case "A192CBC-HS384":
		return 48
	case "A256CBC-HS512":
		return 64
	}
	return 0
}

func headerBytes(header map[string]any, name string) ([]byte, error) {
	text, ok := header[name].(string)
	if !ok {
		if _, present := header[name]; present {
			return nil, errJWEDecrypt
		}
		return nil, nil
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil {
		return nil, errJWEDecrypt
	}
	return raw, nil
}

// unwrapCEK recovers the content encryption key.
func unwrapCEK(key *decryptionKey, alg, enc string, header map[string]any, encryptedKey []byte) ([]byte, error) {
	switch {
	case alg == "RSA-OAEP-256":
		priv, err := rsaPrivateFromJWK(key.jwk)
		if err != nil {
			return nil, errJWEDecrypt
		}
		cek, err := rsa.DecryptOAEP(sha256.New(), nil, priv, encryptedKey, nil)
		if err != nil || len(cek) != cekLen(enc) {
			return nil, errJWEDecrypt
		}
		return cek, nil
	case strings.HasPrefix(alg, "ECDH-ES"):
		return ecdhESKey(key, alg, enc, header, encryptedKey)
	}
	if spec, ok := mlkemAlgs[alg]; ok {
		ek, err := headerBytes(header, "ek")
		if err != nil || ek == nil {
			return nil, errJWEDecrypt
		}
		ss, err := mlkemDecapsulate(key, spec.set, ek)
		if err != nil {
			return nil, errJWEDecrypt
		}
		if spec.kwLen == 0 {
			if len(encryptedKey) != 0 {
				return nil, errJWEDecrypt
			}
			return kmac256(ss, mlkemKDFInput(enc, cekLen(enc)), cekLen(enc)), nil
		}
		kek := kmac256(ss, mlkemKDFInput(alg, spec.kwLen), spec.kwLen)
		cek, err := aesKeyUnwrap(kek, encryptedKey)
		if err != nil || len(cek) != cekLen(enc) {
			return nil, errJWEDecrypt
		}
		return cek, nil
	}
	if strings.HasSuffix(alg, "-KE") {
		suite, ok := hpkeSuites[strings.TrimSuffix(alg, "-KE")]
		if !ok {
			return nil, errJWEDecrypt
		}
		ek, err := headerBytes(header, "ek")
		if err != nil || ek == nil {
			return nil, errJWEDecrypt
		}
		info := append(append(append([]byte("JOSE-HPKE rcpt"), 0xFF), enc...), 0xFF)
		cek, err := hpkeOpen(key, alg, suite, ek, info, nil, encryptedKey)
		if err != nil || len(cek) != cekLen(enc) {
			return nil, errJWEDecrypt
		}
		return cek, nil
	}
	return nil, errJWEDecrypt
}

// ecdhESKey is RFC 7518 4.6: Z from the header's epk and the key, then the
// Concat KDF (SHA-256) with AlgorithmID enc (direct) or alg (key wrap).
func ecdhESKey(key *decryptionKey, alg, enc string, header map[string]any, encryptedKey []byte) ([]byte, error) {
	priv, err := ecdhPrivateFromJWK(key.jwk)
	if err != nil {
		return nil, errJWEDecrypt
	}
	epk, ok := header["epk"].(map[string]any)
	if !ok || sprint(epk["kty"]) != "EC" || sprint(epk["crv"]) != key.crv {
		return nil, errJWEDecrypt
	}
	curve, size, _ := ecdhCurve(key.crv)
	x, err1 := jwkBytes(epk, "x")
	y, err2 := jwkBytes(epk, "y")
	if err1 != nil || err2 != nil || len(x) != size || len(y) != size {
		return nil, errJWEDecrypt
	}
	pub, err := curve.NewPublicKey(append(append([]byte{0x04}, x...), y...))
	if err != nil {
		return nil, errJWEDecrypt
	}
	z, err := priv.ECDH(pub)
	if err != nil {
		return nil, errJWEDecrypt
	}
	apu, err := headerBytes(header, "apu")
	if err != nil {
		return nil, err
	}
	apv, err := headerBytes(header, "apv")
	if err != nil {
		return nil, err
	}
	algID, length := enc, cekLen(enc)
	if alg != "ECDH-ES" {
		algID = alg
		length = map[string]int{"ECDH-ES+A128KW": 16, "ECDH-ES+A192KW": 24, "ECDH-ES+A256KW": 32}[alg]
	}
	derived := concatKDF(z, algID, apu, apv, length)
	if alg == "ECDH-ES" {
		if len(encryptedKey) != 0 {
			return nil, errJWEDecrypt
		}
		return derived, nil
	}
	cek, err := aesKeyUnwrap(derived, encryptedKey)
	if err != nil || len(cek) != cekLen(enc) {
		return nil, errJWEDecrypt
	}
	return cek, nil
}

func lengthPrefixed(data []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	return append(out, data...)
}

// concatKDF is NIST SP 800-56A's single-step KDF with SHA-256, as RFC 7518
// 4.6.2 parameterises it.
func concatKDF(z []byte, algID string, apu, apv []byte, length int) []byte {
	other := lengthPrefixed([]byte(algID))
	other = append(other, lengthPrefixed(apu)...)
	other = append(other, lengthPrefixed(apv)...)
	other = binary.BigEndian.AppendUint32(other, uint32(length*8))
	var out []byte
	for counter := uint32(1); len(out) < length; counter++ {
		h := sha256.New()
		var c [4]byte
		binary.BigEndian.PutUint32(c[:], counter)
		h.Write(c[:])
		h.Write(z)
		h.Write(other)
		out = h.Sum(out)
	}
	return out[:length]
}

// mlkemKDFInput is X = uint32be(len(AlgorithmID)) || AlgorithmID ||
// uint32be(L * 8) (OUTBOUND_SPEC.md 8.2: no PartyU/PartyV fields).
func mlkemKDFInput(algorithmID string, length int) []byte {
	return binary.BigEndian.AppendUint32(lengthPrefixed([]byte(algorithmID)), uint32(length*8))
}

// kmac256 is KMAC256(K, X, L, S = "") of NIST SP 800-185 with an output of
// length octets.
func kmac256(key, x []byte, length int) []byte {
	h := sha3.NewCSHAKE256([]byte("KMAC"), nil)
	h.Write(bytepad(encodeString(key), 136))
	h.Write(x)
	h.Write(rightEncode(uint64(length) * 8))
	out := make([]byte, length)
	h.Read(out)
	return out
}

func leftEncode(x uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], x)
	i := 0
	for i < 7 && buf[i] == 0 {
		i++
	}
	return append([]byte{byte(8 - i)}, buf[i:]...)
}

func rightEncode(x uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], x)
	i := 0
	for i < 7 && buf[i] == 0 {
		i++
	}
	return append(append([]byte(nil), buf[i:]...), byte(8-i))
}

func encodeString(s []byte) []byte {
	return append(leftEncode(uint64(len(s))*8), s...)
}

func bytepad(x []byte, w int) []byte {
	out := append(leftEncode(uint64(w)), x...)
	for len(out)%w != 0 {
		out = append(out, 0)
	}
	return out
}

// mlkemDecapsulate is FIPS 203 ML-KEM.Decaps with the key's 64-octet seed
// d || z; the key's pub, when present, must be the seed's.
func mlkemDecapsulate(key *decryptionKey, set int, ct []byte) ([]byte, error) {
	seed, err := jwkBytes(key.jwk, "priv")
	if err != nil || len(seed) != 64 {
		return nil, errJWEDecrypt
	}
	switch set {
	case 512:
		if len(ct) != mlkem512.CiphertextSize {
			return nil, errJWEDecrypt
		}
		_, dk := mlkem512.NewKeyFromSeed(seed)
		ss := make([]byte, mlkem512.SharedKeySize)
		dk.DecapsulateTo(ss, ct)
		return ss, nil
	case 768:
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, errJWEDecrypt
		}
		return dk.Decapsulate(ct)
	case 1024:
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, errJWEDecrypt
		}
		return dk.Decapsulate(ct)
	}
	return nil, errJWEDecrypt
}

// hpkeOpen opens an HPKE base-mode ciphertext (RFC 9180; the post-quantum
// KEMs and SHAKE256 of draft-ietf-hpke-pq) with the key.
func hpkeOpen(key *decryptionKey, alg string, suite hpkeSuite, enc, info, aad, ciphertext []byte) ([]byte, error) {
	switch suite.kem {
	case 0x0021:
		return hpkeOpenX448(key, suite, enc, info, aad, ciphertext)
	case 0x0040:
		return hpkeOpenMLKEM512(key, enc, info, aad, ciphertext)
	}
	var priv hpke.PrivateKey
	var err error
	switch suite.kem {
	case 0x0010, 0x0011, 0x0012:
		ec, perr := ecdhPrivateFromJWK(key.jwk)
		if perr != nil {
			return nil, errJWEDecrypt
		}
		priv, err = hpke.NewDHKEMPrivateKey(ec)
	case 0x0020:
		d, perr := jwkBytes(key.jwk, "d")
		if perr != nil {
			return nil, errJWEDecrypt
		}
		x, perr := ecdh.X25519().NewPrivateKey(d)
		if perr != nil {
			return nil, errJWEDecrypt
		}
		priv, err = hpke.NewDHKEMPrivateKey(x)
	default:
		seed, perr := jwkBytes(key.jwk, "priv")
		if perr != nil {
			return nil, errJWEDecrypt
		}
		kem, kerr := hpke.NewKEM(suite.kem)
		if kerr != nil {
			return nil, errJWEDecrypt
		}
		priv, err = kem.NewPrivateKey(seed)
	}
	if err != nil {
		return nil, errJWEDecrypt
	}
	kdf, err := hpke.NewKDF(suite.kdf)
	if err != nil {
		return nil, errJWEDecrypt
	}
	aead, err := hpke.NewAEAD(suite.aead)
	if err != nil {
		return nil, errJWEDecrypt
	}
	recipient, err := hpke.NewRecipient(enc, priv, kdf, aead, info)
	if err != nil {
		return nil, errJWEDecrypt
	}
	plaintext, err := recipient.Open(aad, ciphertext)
	if err != nil {
		return nil, errJWEDecrypt
	}
	return plaintext, nil
}

// hpkeOpenX448 is DHKEM(X448, HKDF-SHA512) with circl's HPKE.
func hpkeOpenX448(key *decryptionKey, suite hpkeSuite, enc, info, aad, ciphertext []byte) ([]byte, error) {
	d, err := jwkBytes(key.jwk, "d")
	if err != nil || len(d) != x448.Size {
		return nil, errJWEDecrypt
	}
	kem := circlhpke.KEM_X448_HKDF_SHA512
	priv, err := kem.Scheme().UnmarshalBinaryPrivateKey(d)
	if err != nil {
		return nil, errJWEDecrypt
	}
	receiver, err := circlhpke.NewSuite(kem, circlhpke.KDF(suite.kdf), circlhpke.AEAD(suite.aead)).NewReceiver(priv, info)
	if err != nil {
		return nil, errJWEDecrypt
	}
	opener, err := receiver.Setup(enc)
	if err != nil {
		return nil, errJWEDecrypt
	}
	plaintext, err := opener.Open(ciphertext, aad)
	if err != nil {
		return nil, errJWEDecrypt
	}
	return plaintext, nil
}

// hpkeOpenMLKEM512 is HPKE-14: the ML-KEM-512 KEM (0x0040, the shared secret
// is ML-KEM.Decaps's), the one-stage SHAKE256 KDF (0x0011) key schedule of
// draft-ietf-hpke-pq in base mode, and AES-128-GCM (0x0001).
func hpkeOpenMLKEM512(key *decryptionKey, enc, info, aad, ciphertext []byte) ([]byte, error) {
	ss, err := mlkemDecapsulate(key, 512, enc)
	if err != nil {
		return nil, errJWEDecrypt
	}
	suiteID := []byte("HPKE")
	suiteID = binary.BigEndian.AppendUint16(suiteID, 0x0040)
	suiteID = binary.BigEndian.AppendUint16(suiteID, 0x0011)
	suiteID = binary.BigEndian.AppendUint16(suiteID, 0x0001)
	const nk, nn, nh = 16, 12, 64
	secrets := binary.BigEndian.AppendUint16(nil, 0) // empty psk
	secrets = binary.BigEndian.AppendUint16(secrets, uint16(len(ss)))
	secrets = append(secrets, ss...)
	context := []byte{0}                                // mode base
	context = binary.BigEndian.AppendUint16(context, 0) // empty psk_id
	context = binary.BigEndian.AppendUint16(context, uint16(len(info)))
	context = append(context, info...)
	h := sha3.NewSHAKE256()
	h.Write(secrets)
	h.Write([]byte("HPKE-v1"))
	h.Write(suiteID)
	h.Write(binary.BigEndian.AppendUint16(nil, uint16(len("secret"))))
	h.Write([]byte("secret"))
	h.Write(binary.BigEndian.AppendUint16(nil, nk+nn+nh))
	h.Write(context)
	secret := make([]byte, nk+nn+nh)
	h.Read(secret)
	block, err := aes.NewCipher(secret[:nk])
	if err != nil {
		return nil, errJWEDecrypt
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errJWEDecrypt
	}
	// The first message's nonce is base_nonce XOR 0.
	plaintext, err := gcm.Open(nil, secret[nk:nk+nn], ciphertext, aad)
	if err != nil {
		return nil, errJWEDecrypt
	}
	return plaintext, nil
}

// aesKeyUnwrap is RFC 3394 AES Key Unwrap with the default IV.
func aesKeyUnwrap(kek, wrapped []byte) ([]byte, error) {
	if len(wrapped) < 24 || len(wrapped)%8 != 0 {
		return nil, errJWEDecrypt
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, errJWEDecrypt
	}
	n := len(wrapped)/8 - 1
	a := append([]byte(nil), wrapped[:8]...)
	r := make([][]byte, n)
	for i := range r {
		r[i] = append([]byte(nil), wrapped[8*(i+1):8*(i+2)]...)
	}
	buf := make([]byte, 16)
	for j := 5; j >= 0; j-- {
		for i := n; i >= 1; i-- {
			t := uint64(n*j + i)
			var tb [8]byte
			binary.BigEndian.PutUint64(tb[:], t)
			for k := range a {
				buf[k] = a[k] ^ tb[k]
			}
			copy(buf[8:], r[i-1])
			block.Decrypt(buf, buf)
			copy(a, buf[:8])
			copy(r[i-1], buf[8:])
		}
	}
	if subtle.ConstantTimeCompare(a, []byte{0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6}) != 1 {
		return nil, errJWEDecrypt
	}
	out := make([]byte, 0, 8*n)
	for _, block := range r {
		out = append(out, block...)
	}
	return out, nil
}

// decryptContent is RFC 7518 5.2 (AES-CBC with HMAC) or 5.3 (AES-GCM).
func decryptContent(enc string, cek, iv, ciphertext, tag, aad []byte) ([]byte, error) {
	if len(cek) != cekLen(enc) {
		return nil, errJWEDecrypt
	}
	if strings.HasSuffix(enc, "GCM") {
		block, err := aes.NewCipher(cek)
		if err != nil {
			return nil, errJWEDecrypt
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil || len(iv) != gcm.NonceSize() || len(tag) != 16 {
			return nil, errJWEDecrypt
		}
		plaintext, err := gcm.Open(nil, iv, append(append([]byte(nil), ciphertext...), tag...), aad)
		if err != nil {
			return nil, errJWEDecrypt
		}
		return plaintext, nil
	}
	half := len(cek) / 2
	macKey, encKey := cek[:half], cek[half:]
	var newHash func() hash.Hash
	switch enc {
	case "A128CBC-HS256":
		newHash = sha256.New
	case "A192CBC-HS384":
		newHash = sha512.New384
	default:
		newHash = sha512.New
	}
	mac := hmac.New(newHash, macKey)
	mac.Write(aad)
	mac.Write(iv)
	mac.Write(ciphertext)
	mac.Write(binary.BigEndian.AppendUint64(nil, uint64(len(aad))*8))
	if len(tag) != half || !hmac.Equal(mac.Sum(nil)[:half], tag) {
		return nil, errJWEDecrypt
	}
	block, err := aes.NewCipher(encKey)
	if err != nil || len(iv) != aes.BlockSize || len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, errJWEDecrypt
	}
	plaintext := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, ciphertext)
	pad := int(plaintext[len(plaintext)-1])
	if pad == 0 || pad > aes.BlockSize {
		return nil, errJWEDecrypt
	}
	for _, b := range plaintext[len(plaintext)-pad:] {
		if int(b) != pad {
			return nil, errJWEDecrypt
		}
	}
	return plaintext[:len(plaintext)-pad], nil
}

// GenerateEncryptionKey makes a private encryption JWK for alg, with use enc
// and kid: RSA-3072 for RSA-OAEP-256, P-256 for ECDH-ES*, the AKP key (alg
// set) for ML-KEM and the post-quantum HPKE suites, and an EC or OKP key on
// the suite's curve (alg set) for the classical HPKE suites. Register its
// public half (EncryptionJWKS) with the provider.
func GenerateEncryptionKey(alg, kid string) (map[string]any, error) {
	enc := base64.RawURLEncoding.EncodeToString
	jwk := map[string]any{"use": "enc"}
	if kid != "" {
		jwk["kid"] = kid
	}
	ecKey := func(curve elliptic.Curve, crv string) error {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return err
		}
		point, _ := key.PublicKey.Bytes()
		size := (len(point) - 1) / 2
		d, _ := key.Bytes()
		jwk["kty"], jwk["crv"] = "EC", crv
		jwk["x"], jwk["y"], jwk["d"] = enc(point[1:1+size]), enc(point[1+size:]), enc(d)
		return nil
	}
	switch {
	case alg == "RSA-OAEP-256":
		key, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return nil, err
		}
		jwk["kty"], jwk["n"], jwk["e"] = "RSA", enc(key.N.Bytes()), enc(big.NewInt(int64(key.E)).Bytes())
		jwk["d"], jwk["p"], jwk["q"] = enc(key.D.Bytes()), enc(key.Primes[0].Bytes()), enc(key.Primes[1].Bytes())
		jwk["dp"], jwk["dq"], jwk["qi"] = enc(key.Precomputed.Dp.Bytes()), enc(key.Precomputed.Dq.Bytes()), enc(key.Precomputed.Qinv.Bytes())
		jwk["alg"] = alg
		return jwk, nil
	case strings.HasPrefix(alg, "ECDH-ES"):
		jwk["alg"] = alg
		return jwk, ecKey(elliptic.P256(), "P-256")
	}
	if !isJWEAlg(alg) {
		return nil, fmt.Errorf("%s is not a JWE alg this client decrypts", alg)
	}
	jwk["alg"] = alg
	if _, ok := mlkemAlgs[alg]; ok {
		return jwk, akpEncKey(jwk, alg)
	}
	suite := hpkeSuites[strings.TrimSuffix(alg, "-KE")]
	switch suite.kem {
	case 0x0010:
		return jwk, ecKey(elliptic.P256(), "P-256")
	case 0x0011:
		return jwk, ecKey(elliptic.P384(), "P-384")
	case 0x0012:
		return jwk, ecKey(elliptic.P521(), "P-521")
	case 0x0020:
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		jwk["kty"], jwk["crv"], jwk["x"], jwk["d"] = "OKP", "X25519", enc(key.PublicKey().Bytes()), enc(key.Bytes())
		return jwk, nil
	case 0x0021:
		var d, x x448.Key
		if _, err := rand.Read(d[:]); err != nil {
			return nil, err
		}
		x448.KeyGen(&x, &d)
		jwk["kty"], jwk["crv"], jwk["x"], jwk["d"] = "OKP", "X448", enc(x[:]), enc(d[:])
		return jwk, nil
	}
	return jwk, akpEncKey(jwk, alg)
}

// akpEncKey fills an AKP encryption JWK: priv the seed, pub the
// encapsulation key.
func akpEncKey(jwk map[string]any, alg string) error {
	enc := base64.RawURLEncoding.EncodeToString
	seed := make([]byte, akpEncSeedSize(alg))
	if _, err := rand.Read(seed); err != nil {
		return err
	}
	pub, err := akpEncPublic(alg, seed)
	if err != nil {
		return err
	}
	jwk["kty"], jwk["priv"], jwk["pub"] = "AKP", enc(seed), enc(pub)
	return nil
}

// akpEncPublic derives the encapsulation key of an AKP encryption key.
func akpEncPublic(alg string, seed []byte) ([]byte, error) {
	set := 0
	if spec, ok := mlkemAlgs[alg]; ok {
		set = spec.set
	} else {
		switch hpkeSuites[strings.TrimSuffix(alg, "-KE")].kem {
		case 0x0040:
			set = 512
		case 0x0041:
			set = 768
		case 0x0042:
			set = 1024
		}
	}
	switch set {
	case 512:
		pub, _ := mlkem512.NewKeyFromSeed(seed)
		return pub.MarshalBinary()
	case 768:
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, err
		}
		return dk.EncapsulationKey().Bytes(), nil
	case 1024:
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, err
		}
		return dk.EncapsulationKey().Bytes(), nil
	}
	kem, err := hpke.NewKEM(hpkeSuites[strings.TrimSuffix(alg, "-KE")].kem)
	if err != nil {
		return nil, err
	}
	priv, err := kem.NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	return priv.PublicKey().Bytes(), nil
}

// publicEncryptionJWK is the public half of a private encryption JWK.
func publicEncryptionJWK(jwk map[string]any) map[string]any {
	out := map[string]any{}
	for name, value := range jwk {
		switch name {
		case "d", "p", "q", "dp", "dq", "qi", "priv", "oth", "k":
			continue
		}
		out[name] = value
	}
	return out
}

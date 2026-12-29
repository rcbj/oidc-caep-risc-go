// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwe"
)

// jweHeader is the protected header of a compact JWE.
func jweHeader(t *testing.T, token string) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.Split(token, ".")[0])
	if err != nil {
		t.Fatal(err)
	}
	var header map[string]any
	if err := json.Unmarshal(raw, &header); err != nil {
		t.Fatal(err)
	}
	return header
}

// Every alg this client decrypts has a provider, and every vector of a
// standard row opens through jwx itself (joseDecryptJWE), not only through
// decryptJWE.
func TestJWEProviderRoutesEveryVector(t *testing.T) {
	for _, alg := range JWEKeyManagementAlgs {
		if jweProviderOf(alg) == "" {
			t.Errorf("%s has no JWE provider", alg)
		}
	}
	standard := 0
	for _, v := range loadJWEVectors(t) {
		if jweProviderOf(v.Alg) != joseStandard {
			continue
		}
		key, err := newDecryptionKey(v.PrivateJWK)
		if err != nil {
			t.Fatalf("%s: the vector's key is refused: %v", v.file, err)
		}
		plaintext, err := joseDecryptJWE(v.JWE, v.Alg, jweHeader(t, v.JWE), key)
		if !v.valid() {
			if !errors.Is(err, errJWEDecrypt) {
				t.Errorf("%s: a wrong-key JWE gave %v through jwx", v.file, err)
			}
			continue
		}
		if err != nil || string(plaintext) != v.Plaintext {
			t.Errorf("%s: jwx did not open it: %v", v.file, err)
		}
		standard++
	}
	if standard == 0 {
		t.Fatal("no standard JWE vector was checked")
	}
}

// The iya JWE rows, and what each waits for. A row leaves this list by
// moving to standard in jweProviders, once its release ships and the
// vectors pass.
func TestJWEIyaRowsAndWhatTheyWaitFor(t *testing.T) {
	var got []string
	for alg, row := range jweProviders {
		if row.provider != joseIya {
			continue
		}
		if row.pending == "" {
			t.Errorf("the iya row %s names no release it waits for", alg)
		}
		got = append(got, alg)
	}
	var want []string
	for _, alg := range JWEKeyManagementAlgs {
		if strings.HasPrefix(alg, "ML-KEM-") || (strings.HasPrefix(alg, "HPKE-") && !containsString([]string{"HPKE-0-KE", "HPKE-1-KE", "HPKE-2-KE", "HPKE-3-KE", "HPKE-7-KE"}, alg)) {
			want = append(want, alg)
		}
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("the iya JWE rows are %v, not %v", got, want)
	}
	for _, alg := range want {
		t.Logf("%s waits for %s", alg, jweProviders[alg].pending)
	}
}

// Many goroutines, started together, open standard and iya JWEs at once.
func TestJWEProviderConcurrently(t *testing.T) {
	type item struct {
		v   jweVector
		key *decryptionKey
	}
	var items []item
	kinds := map[string]bool{}
	for _, v := range loadJWEVectors(t) {
		key, err := newDecryptionKey(v.PrivateJWK)
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, item{v, key})
		kinds[jweProviderOf(v.Alg)] = true
	}
	if !kinds[joseStandard] || !kinds[joseIya] {
		t.Fatalf("the vectors reach only %v", kinds)
	}
	const workers = 16
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan string, workers*len(items))
	ready.Add(workers)
	done.Add(workers)
	for w := 0; w < workers; w++ {
		go func(w int) {
			defer done.Done()
			ready.Done()
			<-start
			for i := range items {
				it := items[(i+w)%len(items)]
				plaintext, _, err := decryptJWE(it.v.JWE, []*decryptionKey{it.key}, jweOptions{AllowCBC: true})
				if it.v.valid() && (err != nil || string(plaintext) != it.v.Plaintext) {
					errs <- it.v.file + " did not decrypt"
				}
				if !it.v.valid() && !errors.Is(err, errJWEDecrypt) {
					errs <- it.v.file + " did not fail with the uniform error"
				}
			}
		}(w)
	}
	ready.Wait()
	close(start)
	done.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

// Base64url segments are decoded strictly: a JWE whose segment ends in a
// non-canonical character (the same octets, with unused trailing bits set),
// whose ephemeral key does, or whose private key member does, is refused, on
// a standard row and on an iya one.
func TestJWENonCanonicalBase64urlIsRefused(t *testing.T) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	bump := func(segment string) (string, bool) {
		if len(segment)%4 == 0 || segment == "" {
			return "", false
		}
		last := strings.IndexByte(alphabet, segment[len(segment)-1])
		unused := map[int]int{2: 4, 3: 2}[len(segment)%4]
		if unused == 0 || last < 0 || last%(1<<unused) != 0 {
			return "", false
		}
		return segment[:len(segment)-1] + string(alphabet[last+1]), true
	}
	open := func(token string, key *decryptionKey) error {
		_, _, err := decryptJWE(token, []*decryptionKey{key}, jweOptions{AllowCBC: true})
		return err
	}
	rows := map[string]bool{}
	members, epks := 0, 0
	for _, v := range loadJWEVectors(t) {
		if !v.valid() {
			continue
		}
		key, err := newDecryptionKey(v.PrivateJWK)
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(v.JWE, ".")
		for i := range parts {
			changed, ok := bump(parts[i])
			if !ok {
				continue
			}
			again := append([]string(nil), parts...)
			again[i] = changed
			if open(strings.Join(again, "."), key) == nil {
				t.Errorf("%s: segment %d with a non-canonical last character decrypted", v.file, i)
			}
			rows[jweProviderOf(v.Alg)] = true
		}
		// The ephemeral key's coordinates, in a re-encoded header (the
		// header is the AAD, so the tag fails too: what is checked is that
		// the refusal is the uniform error, not a parse that went through).
		header := jweHeader(t, v.JWE)
		if epk, ok := header["epk"].(map[string]any); ok {
			for _, name := range []string{"x", "y"} {
				text, ok := epk[name].(string)
				if !ok {
					continue
				}
				changed, ok := bump(text)
				if !ok {
					continue
				}
				copied := map[string]any{}
				for k, value := range epk {
					copied[k] = value
				}
				copied[name] = changed
				again := map[string]any{}
				for k, value := range header {
					again[k] = value
				}
				again["epk"] = copied
				raw, _ := json.Marshal(again)
				token := base64.RawURLEncoding.EncodeToString(raw) + "." + strings.Join(parts[1:], ".")
				if err := open(token, key); !errors.Is(err, errJWEDecrypt) {
					t.Errorf("%s: an epk %s with a non-canonical last character gave %v", v.file, name, err)
				}
				epks++
			}
		}
		for _, member := range []string{"n", "e", "d", "p", "q", "x", "y", "priv"} {
			text, ok := v.PrivateJWK[member].(string)
			if !ok {
				continue
			}
			changed, ok := bump(text)
			if !ok {
				continue
			}
			jwk := map[string]any{}
			for name, value := range v.PrivateJWK {
				jwk[name] = value
			}
			jwk[member] = changed
			if bad, err := newDecryptionKey(jwk); err == nil && open(v.JWE, bad) == nil {
				t.Errorf("%s: a key whose %s has a non-canonical last character decrypted", v.file, member)
			}
			members++
		}
	}
	if !rows[joseStandard] || !rows[joseIya] {
		t.Fatalf("the check reached only %v", rows)
	}
	if members == 0 || epks == 0 {
		t.Fatalf("key members checked: %d, epk members checked: %d", members, epks)
	}
}

// jwxCoreKeyEncryption and jwxCoreContentEncryption are what jwx v4.9.0's
// core registers, and all its registries hold here: this library imports no
// jwx extension module and registers nothing.
const (
	jwxCoreKeyEncryption     = "A128GCMKW,A128KW,A192GCMKW,A192KW,A256GCMKW,A256KW,ECDH-ES,ECDH-ES+A128KW,ECDH-ES+A192KW,ECDH-ES+A256KW,HPKE-0-KE,HPKE-1-KE,HPKE-2-KE,HPKE-3-KE,HPKE-4-KE,HPKE-7-KE,PBES2-HS256+A128KW,PBES2-HS384+A192KW,PBES2-HS512+A256KW,RSA-OAEP,RSA-OAEP-256,RSA-OAEP-384,RSA-OAEP-512,RSA1_5,dir"
	jwxCoreContentEncryption = "A128CBC-HS256,A128GCM,A192CBC-HS384,A192GCM,A256CBC-HS512,A256GCM"
)

func jwxKeyEncryption() string {
	var names []string
	for _, alg := range jwa.KeyEncryptionAlgorithms() {
		names = append(names, alg.String())
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

func jwxContentEncryption() string {
	var names []string
	for _, alg := range jwa.ContentEncryptionAlgorithms() {
		names = append(names, alg.String())
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

// Decrypting on every row leaves jwx's JWE registries holding exactly what
// its core registers.
func TestJWELeavesTheJWXRegistriesAlone(t *testing.T) {
	check := func(when string) {
		if got := jwxKeyEncryption(); got != jwxCoreKeyEncryption {
			t.Fatalf("%s, jwx's key encryption registry is\n%s\nnot\n%s", when, got, jwxCoreKeyEncryption)
		}
		if got := jwxContentEncryption(); got != jwxCoreContentEncryption {
			t.Fatalf("%s, jwx's content encryption registry is\n%s\nnot\n%s", when, got, jwxCoreContentEncryption)
		}
	}
	check("before decrypting")
	for _, v := range loadJWEVectors(t) {
		key, err := newDecryptionKey(v.PrivateJWK)
		if err != nil {
			t.Fatal(err)
		}
		_, _, _ = decryptJWE(v.JWE, []*decryptionKey{key}, jweOptions{AllowCBC: true})
	}
	check("after decrypting every vector")
}

// jweRefusalToken is a five-part JWE whose protected header is header and
// whose other segments are placeholders.
func jweRefusalToken(header string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(header)) + ".AAAA.AAAA.AAAA.AAAA"
}

// Each refused header is refused before any key is tried, with its own
// message, whoever the provider of the alg would be.
func TestJWERefusals(t *testing.T) {
	jwk, err := GenerateEncryptionKey("RSA-OAEP-256", "k1")
	if err != nil {
		t.Fatal(err)
	}
	key, err := newDecryptionKey(jwk)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, header, want string }{
		{"zip", `{"alg":"RSA-OAEP-256","enc":"A256GCM","zip":"DEF"}`, "compressed JWE (zip) is refused"},
		{"crit", `{"alg":"RSA-OAEP-256","enc":"A256GCM","crit":["exp"],"exp":1}`, "crit member"},
		{"RSA1_5", `{"alg":"RSA1_5","enc":"A256GCM"}`, "not one this client decrypts"},
		{"RSA-OAEP", `{"alg":"RSA-OAEP","enc":"A256GCM"}`, "not one this client decrypts"},
		{"dir", `{"alg":"dir","enc":"A256GCM"}`, "not one this client decrypts"},
		{"A256KW", `{"alg":"A256KW","enc":"A256GCM"}`, "not one this client decrypts"},
		{"A256GCMKW", `{"alg":"A256GCMKW","enc":"A256GCM"}`, "not one this client decrypts"},
		{"PBES2-HS256+A128KW", `{"alg":"PBES2-HS256+A128KW","enc":"A256GCM","p2s":"AAAA","p2c":1000}`, "not one this client decrypts"},
		{"PBES2-HS512+A256KW", `{"alg":"PBES2-HS512+A256KW","enc":"A256GCM","p2s":"AAAA","p2c":1000}`, "not one this client decrypts"},
		{"CBC without allowCbcJwe", `{"alg":"RSA-OAEP-256","enc":"A128CBC-HS256"}`, "allowCbcJwe"},
		{"duplicate alg", `{"alg":"RSA-OAEP-256","alg":"ML-KEM-768","enc":"A256GCM"}`, "not a JSON object"},
		{"duplicate enc", `{"alg":"ML-KEM-768","enc":"A256GCM","enc":"A128GCM","ek":"AAAA"}`, "not a JSON object"},
		{"duplicate ek", `{"alg":"ML-KEM-768","enc":"A256GCM","ek":"AAAA","ek":"AAAB"}`, "not a JSON object"},
		{"duplicate epk", `{"alg":"ECDH-ES","enc":"A256GCM","epk":{"kty":"EC"},"epk":{"kty":"EC"}}`, "not a JSON object"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := decryptJWE(jweRefusalToken(c.header), []*decryptionKey{key}, jweOptions{})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error containing %q", err, c.want)
			}
		})
	}
}

// Base64url is the alphabet only: a CR or LF inside a segment (which Go's
// decoder would otherwise skip) is refused, on a standard row and an iya one.
func TestJWEEmbeddedNewlineIsRefused(t *testing.T) {
	rows := map[string]bool{}
	for _, v := range loadJWEVectors(t) {
		if !v.valid() {
			continue
		}
		key, err := newDecryptionKey(v.PrivateJWK)
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(v.JWE, ".")
		for i := range parts {
			if len(parts[i]) < 2 {
				continue
			}
			for _, nl := range []string{"\n", "\r"} {
				again := append([]string(nil), parts...)
				again[i] = parts[i][:1] + nl + parts[i][1:]
				if _, _, err := decryptJWE(strings.Join(again, "."), []*decryptionKey{key}, jweOptions{AllowCBC: true}); err == nil {
					t.Errorf("%s: segment %d with an embedded %q decrypted", v.file, i, nl)
				}
			}
			rows[jweProviderOf(v.Alg)] = true
		}
		if x, ok := v.PrivateJWK["d"].(string); ok && len(x) > 1 {
			jwk := map[string]any{}
			for name, value := range v.PrivateJWK {
				jwk[name] = value
			}
			jwk["d"] = x[:1] + "\n" + x[1:]
			if _, err := newDecryptionKey(jwk); err == nil {
				t.Errorf("%s: a key whose d has an embedded newline was accepted", v.file)
			}
		}
	}
	if !rows[joseStandard] || !rows[joseIya] {
		t.Fatalf("the check reached only %v", rows)
	}
}

// jwx core v4.9.0 has key encryption names for some HPKE-n-KE suites. Such
// a row is standard only because jwe.Decrypt opens every one of its valid
// vectors; this test fails when that holds for a row still iya, or stops
// holding for a standard one.
func TestJWEHPKEKERowsJWXDoesNotYetOpen(t *testing.T) {
	valid := map[string]int{}
	opened := map[string]int{}
	for _, v := range loadJWEVectors(t) {
		if !strings.HasPrefix(v.Alg, "HPKE-") || !strings.HasSuffix(v.Alg, "-KE") || !v.valid() {
			continue
		}
		algorithm, ok := jwa.LookupKeyEncryptionAlgorithm(v.Alg)
		if !ok {
			continue
		}
		valid[v.Alg]++
		var raw any
		switch v.PrivateJWK["kty"] {
		case "EC":
			if key, err := ecdhPrivateFromJWK(v.PrivateJWK); err == nil {
				raw = key
			}
		case "OKP":
			if d, err := jwkBytes(v.PrivateJWK, "d"); err == nil && v.PrivateJWK["crv"] == "X25519" {
				if key, err := ecdh.X25519().NewPrivateKey(d); err == nil {
					raw = key
				}
			}
		}
		if raw == nil {
			continue
		}
		plaintext, err := jwe.Decrypt([]byte(v.JWE), jwe.WithKey(algorithm, raw))
		if err == nil && string(plaintext) == v.Plaintext {
			opened[v.Alg]++
		}
	}
	if len(valid) == 0 {
		t.Fatal("no HPKE-n-KE vector has a jwx name")
	}
	for alg, n := range valid {
		t.Logf("%s: jwx opens %d of %d vectors", alg, opened[alg], n)
		if opened[alg] == n && jweProviderOf(alg) == joseIya {
			t.Errorf("%s: jwx core opens every vector; move it to standard in jweProviders", alg)
		}
		if opened[alg] != n && jweProviderOf(alg) == joseStandard {
			t.Errorf("%s is a standard row, and jwx opens %d of its %d vectors", alg, opened[alg], n)
		}
	}
}

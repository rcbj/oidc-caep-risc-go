// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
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
		if strings.HasPrefix(alg, "ML-KEM-") || strings.HasPrefix(alg, "HPKE-") {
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

// jwxRegistries lists jwx's process-wide algorithm registries.
func jwxRegistries() string {
	var names []string
	for _, alg := range jwa.SignatureAlgorithms() {
		names = append(names, "sig:"+alg.String())
	}
	for _, alg := range jwa.KeyEncryptionAlgorithms() {
		names = append(names, "kek:"+alg.String())
	}
	for _, alg := range jwa.ContentEncryptionAlgorithms() {
		names = append(names, "enc:"+alg.String())
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

// Decrypting, verifying and signing on every row leaves jwx's registries as
// they were: the iya rows are dispatched before jwx and never written into
// them, so another jwx user in the program keeps its own algorithms.
func TestJWELeavesTheJWXRegistriesAlone(t *testing.T) {
	before := jwxRegistries()
	for _, v := range loadJWEVectors(t) {
		key, err := newDecryptionKey(v.PrivateJWK)
		if err != nil {
			t.Fatal(err)
		}
		_, _, _ = decryptJWE(v.JWE, []*decryptionKey{key}, jweOptions{AllowCBC: true})
	}
	for _, v := range joseVectors(t) {
		joseVerifyVector(v)
	}
	if after := jwxRegistries(); after != before {
		t.Fatalf("jwx's registries changed:\n%s\n%s", before, after)
	}
	for alg, row := range jweProviders {
		if row.provider != joseIya {
			continue
		}
		if _, ok := jwa.LookupKeyEncryptionAlgorithm(alg); ok {
			t.Logf("jwx itself knows %s (its own built-in); it is still opened by this library", alg)
		}
	}
}

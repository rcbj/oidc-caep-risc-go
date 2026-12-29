// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

// The JOSE provider's own tests (shared, apart from the package line, by the
// Go auth libraries). They read testdata/sig-interop directly, so they prove
// the route each vector takes, not only that some route verifies it.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

type joseVector struct {
	file   string
	Alg    string `json:"alg"`
	Token  string `json:"token"`
	Expect string `json:"expect"`
	JWKS   struct {
		Keys []map[string]any `json:"keys"`
	} `json:"jwks"`
}

func joseVectors(t *testing.T) []joseVector {
	t.Helper()
	dir := filepath.Join("testdata", "sig-interop")
	raw, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		Vectors []struct {
			File string `json:"file"`
			Kind string `json:"kind"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}
	var out []joseVector
	for _, entry := range index.Vectors {
		if entry.Kind != "jws" {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(entry.File)))
		if err != nil {
			t.Fatal(err)
		}
		var v joseVector
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatalf("%s: %v", entry.File, err)
		}
		v.file = entry.File
		if _, ok := jwsProviders[v.Alg]; !ok {
			// Not a provider row (HMAC is a caller's own, where it takes
			// one at all); the caller's own tests cover it.
			continue
		}
		out = append(out, v)
	}
	if len(out) < 100 {
		t.Fatalf("only %d JWS vectors were found", len(out))
	}
	return out
}

// joseVectorKey is the key a vector's row is verified with: jwx's import for
// a standard row, the iya reader's for an iya one.
func joseVectorKey(alg string, raw map[string]any) (any, error) {
	crv, _ := raw["crv"].(string)
	switch jwsProviderOf(alg, crv) {
	case joseStandard:
		return joseStandardKey(raw, 2048)
	case joseIya:
		if alg == "EdDSA" {
			text, _ := raw["x"].(string)
			x, err := base64.RawURLEncoding.DecodeString(text)
			if err != nil {
				return nil, err
			}
			return ed448FromX(x)
		}
		if alg == "ES256K" {
			return joseSecp256k1Key(raw)
		}
		return akpFromJWK(raw)
	}
	return nil, errors.New(alg + " (crv " + crv + ") has no provider")
}

func joseVerifyVector(v joseVector) bool {
	parts := strings.Split(v.Token, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	for _, raw := range v.JWKS.Keys {
		key, err := joseVectorKey(v.Alg, raw)
		if err != nil {
			continue
		}
		if _, ok := joseVerifyToken(v.Token, v.Alg, key, 2048, []byte(parts[0]+"."+parts[1]), sig); ok {
			return true
		}
	}
	return false
}

// Every vector goes through the route its row names: a standard row's key is
// a jwx key and jwx verifies it (the Ed448 row excepted, which no jwx call
// takes), an iya row's through sigalgs.go, never jwx. Every valid
// vector verifies and every negative one is refused.
func TestJOSEProviderRoutesEveryVector(t *testing.T) {
	routed := map[string]bool{}
	for _, v := range joseVectors(t) {
		crv, _ := v.JWKS.Keys[0]["crv"].(string)
		provider := jwsProviderOf(v.Alg, crv)
		key, err := joseVectorKey(v.Alg, v.JWKS.Keys[0])
		if err != nil {
			t.Fatalf("%s: the key cannot be read for its row: %v", v.file, err)
		}
		switch provider {
		case joseStandard:
			if _, ok := key.(jwk.Key); !ok {
				t.Fatalf("%s: a standard row's key is a %T, not a jwx key", v.file, key)
			}
		case joseIya:
			if _, ok := key.(joseIyaVerifier); !ok && v.Alg != "EdDSA" {
				t.Fatalf("%s: an iya row's key is a %T", v.file, key)
			}
		}
		ok := joseVerifyVector(v)
		if v.Expect == "valid" && !ok {
			t.Errorf("%s (%s, %s) does not verify", v.file, v.Alg, provider)
		}
		if v.Expect != "valid" && ok {
			t.Errorf("%s (%s, %s) is expected to fail and verifies", v.file, v.Alg, provider)
		}
		if v.Expect == "valid" && ok {
			routed[provider+" "+v.Alg+"/"+crv] = true
		}
	}
	for name, row := range jwsProviders {
		if name == "Ed25519" {
			// iya-sts never signs with the RFC 9864 Ed25519 name; the
			// callers' own tests cover it.
			continue
		}
		found := false
		for key := range routed {
			alg := strings.SplitN(strings.TrimPrefix(key, row.provider+" "), "/", 2)[0]
			if strings.HasPrefix(key, row.provider+" ") && (alg == name || (name == joseEdDSAEd448 && strings.HasSuffix(key, "EdDSA/Ed448"))) {
				found = true
			}
		}
		if !found {
			t.Errorf("no vector verified through the %s row %s", row.provider, name)
		}
	}
}

// Every iya row names the library release it waits for, so moving it is a
// checklist item: this list is that checklist, and it fails when a row is
// added or moved without updating it.
func TestJOSEIyaRowsAndWhatTheyWaitFor(t *testing.T) {
	want := []string{
		"ES256K", "EdDSA/Ed448", "ML-DSA-44-ES256", "ML-DSA-44-Ed25519", "ML-DSA-65-ES256",
		"ML-DSA-65-ES384", "ML-DSA-65-Ed25519", "ML-DSA-87-ES384", "ML-DSA-87-Ed448",
		"SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s",
	}
	var got []string
	for name, row := range jwsProviders {
		switch row.provider {
		case joseIya:
			if row.pending == "" {
				t.Errorf("the iya row %s does not say what it waits for", name)
			}
			got = append(got, name)
			t.Logf("iya %-20s waits for %s", name, row.pending)
		case joseStandard:
			if row.pending != "" {
				t.Errorf("the standard row %s still names %q", name, row.pending)
			}
		default:
			t.Errorf("%s has the provider %q", name, row.provider)
		}
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("the iya rows are %v, want %v", got, want)
	}
}

// Verifying standard and iya algorithms from many goroutines at once
// (started together by a barrier) gives every one the same answer. Run with
// -race. It runs twice: in a fresh process of its own, so the goroutines
// make the first JOSE call of that process (jwx's own lazy set-up
// included), and here.
func TestJOSEProviderConcurrently(t *testing.T) {
	if os.Getenv("JOSE_COLD_START") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestJOSEProviderConcurrently$", "-test.count=1")
		cmd.Env = append(os.Environ(), "JOSE_COLD_START=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("the cold-start run failed: %v\n%s", err, out)
		}
	}
	var valid []joseVector
	var invalid []joseVector
	for _, v := range joseVectors(t) {
		if v.Expect == "valid" {
			valid = append(valid, v)
		} else if len(invalid) < 40 {
			invalid = append(invalid, v)
		}
	}
	const workers = 16
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	errs := make(chan string, workers*(len(valid)+len(invalid)))
	for w := 0; w < workers; w++ {
		ready.Add(1)
		done.Add(1)
		go func(w int) {
			defer done.Done()
			ready.Done()
			<-start
			for i := range valid {
				v := valid[(i+w)%len(valid)]
				if !joseVerifyVector(v) {
					errs <- v.file + " did not verify"
				}
			}
			for i := range invalid {
				v := invalid[(i+w)%len(invalid)]
				if joseVerifyVector(v) {
					errs <- v.file + " verified"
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

// Base64url segments are decoded strictly: a token whose header, payload or
// signature segment ends in a non-canonical character (the same octets, with
// unused trailing bits set) is refused, on a standard row and on an iya one.
func TestJOSENonCanonicalBase64urlIsRefused(t *testing.T) {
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
	rows := map[string]bool{}
	for _, v := range joseVectors(t) {
		if v.Expect != "valid" {
			continue
		}
		crv, _ := v.JWKS.Keys[0]["crv"].(string)
		provider := jwsProviderOf(v.Alg, crv)
		parts := strings.Split(v.Token, ".")
		for i := range parts {
			changed, ok := bump(parts[i])
			if !ok {
				continue
			}
			again := append([]string(nil), parts...)
			again[i] = changed
			bad := v
			bad.Token = strings.Join(again, ".")
			if joseVerifyVector(bad) {
				t.Errorf("%s (%s): segment %d with a non-canonical last character verified", v.file, provider, i)
			}
			if _, _, err := VerifyCompactJWS(bad.Token, v.JWKS.Keys); err == nil {
				t.Errorf("%s (%s): the receiver accepted segment %d with a non-canonical last character", v.file, provider, i)
			}
			rows[provider] = true
		}
	}
	if !rows[joseStandard] || !rows[joseIya] {
		t.Fatalf("the check reached only %v", rows)
	}
	// Go's decoder skips CR and LF even when strict: a segment with one
	// inside is not base64url, on either kind of row.
	newlines := map[string]bool{}
	for _, v := range joseVectors(t) {
		if v.Expect != "valid" {
			continue
		}
		crv, _ := v.JWKS.Keys[0]["crv"].(string)
		provider := jwsProviderOf(v.Alg, crv)
		parts := strings.Split(v.Token, ".")
		for i := range parts {
			if len(parts[i]) < 2 {
				continue
			}
			for _, white := range []string{"\n", "\r"} {
				again := append([]string(nil), parts...)
				again[i] = parts[i][:1] + white + parts[i][1:]
				bad := v
				bad.Token = strings.Join(again, ".")
				if joseVerifyVector(bad) {
					t.Errorf("%s (%s): segment %d with an embedded %q verified", v.file, provider, i, white)
				}
				if _, _, err := VerifyCompactJWS(bad.Token, v.JWKS.Keys); err == nil {
					t.Errorf("%s (%s): the receiver accepted segment %d with an embedded %q", v.file, provider, i, white)
				}
			}
			newlines[provider] = true
		}
		for _, member := range []string{"n", "x", "pub"} {
			text, ok := v.JWKS.Keys[0][member].(string)
			if !ok || len(text) < 2 {
				continue
			}
			key := map[string]any{}
			for name, value := range v.JWKS.Keys[0] {
				key[name] = value
			}
			key[member] = text[:1] + "\n" + text[1:]
			if _, _, err := VerifyCompactJWS(v.Token, []map[string]any{key}); err == nil {
				t.Errorf("%s: the receiver used a key whose %s has an embedded newline", v.file, member)
			}
		}
	}
	if !newlines[joseStandard] || !newlines[joseIya] {
		t.Fatalf("the newline check reached only %v", newlines)
	}
	// The same for the key's own members.
	members := 0
	for _, v := range joseVectors(t) {
		if v.Expect != "valid" {
			continue
		}
		for _, member := range []string{"n", "e", "x", "y", "pub"} {
			text, ok := v.JWKS.Keys[0][member].(string)
			if !ok {
				continue
			}
			changed, ok := bump(text)
			if !ok {
				continue
			}
			key := map[string]any{}
			for name, value := range v.JWKS.Keys[0] {
				key[name] = value
			}
			key[member] = changed
			if _, _, err := VerifyCompactJWS(v.Token, []map[string]any{key}); err == nil {
				t.Errorf("%s: the receiver used a key whose %s has a non-canonical last character", v.file, member)
			}
			members++
		}
	}
	if members == 0 {
		t.Fatal("no key member was checked")
	}
}

// The signature algorithms, curves and key types jwx v4.9.0's core
// registers by itself (on Go 1.27, with ML-DSA). jwx's registries are
// process-wide, and this library adds nothing to them: no registration, and
// none of jwx's extension modules, whose init functions register more.
var (
	joseJWXSignatureAlgorithms = "ES256,ES384,ES512,Ed25519,EdDSA,HS256,HS384,HS512,ML-DSA-44,ML-DSA-65,ML-DSA-87,PS256,PS384,PS512,RS256,RS384,RS512,none"
	joseJWXCurves              = "Ed25519,P-256,P-384,P-521,X25519,X448"
	joseJWXKeyTypes            = "AKP,EC,OKP,RSA,oct"
)

func joseSorted[T fmt.Stringer](list []T) string {
	var names []string
	for _, item := range list {
		names = append(names, item.String())
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

// joseCheckJWXRegistry fails unless jwx's registries hold exactly what its
// core registers.
func joseCheckJWXRegistry(t *testing.T, when string) {
	t.Helper()
	for _, c := range []struct{ what, got, want string }{
		{"signature algorithms", joseSorted(jwa.SignatureAlgorithms()), joseJWXSignatureAlgorithms},
		{"curves", joseSorted(jwa.EllipticCurveAlgorithms()), joseJWXCurves},
		{"key types", joseSorted(jwa.KeyTypes()), joseJWXKeyTypes},
	} {
		if c.got != c.want {
			t.Errorf("%s, jwx's %s are %s, not jwx core's %s", when, c.what, c.got, c.want)
		}
	}
	for name, row := range jwsProviders {
		if row.provider != joseIya {
			continue
		}
		if _, ok := jwa.LookupSignatureAlgorithm(name); ok {
			t.Errorf("%s, jwx knows the iya row %s", when, name)
		}
	}
}

// The iya rows are this library's own and are never written into jwx's
// process-wide registries, so another jwx user in the program (one that
// imports github.com/jwx-go/compsig/v4 or es256k, say) keeps its own
// registrations, and none of ours appear to it.
func TestJOSELeavesTheJWXRegistryAlone(t *testing.T) {
	joseCheckJWXRegistry(t, "before verifying")
	for _, v := range joseVectors(t) {
		joseVerifyVector(v)
	}
	joseCheckJWXRegistry(t, "after verifying")
}

// The protected header of an iya row is a JSON object without a duplicate
// member, as jwx requires of a standard one.
func TestJOSEIyaHeaderRefusesDuplicateMembers(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	if !joseIyaHeader(enc([]byte(`{"alg":"SLH-DSA-SHA2-128s","kid":"k"}`)), "SLH-DSA-SHA2-128s") {
		t.Fatal("a plain header was refused")
	}
	for _, header := range []string{
		`{"alg":"SLH-DSA-SHA2-128s","alg":"SLH-DSA-SHA2-128s"}`,
		`{"alg":"SLH-DSA-SHA2-128s","kid":"a","kid":"b"}`,
		`{"alg":"RS256","alg":"SLH-DSA-SHA2-128s"}`,
		`{"alg":"SLH-DSA-SHA2-128s","crit":["x"]}`,
		`{"alg":"SLH-DSA-SHA2-128s","b64":false}`,
		`["SLH-DSA-SHA2-128s"]`,
		`{"alg":"SLH-DSA-SHA2-128s"} {}`,
		`{"alg":"SLH-DSA-SHA2-128s"`,
	} {
		if joseIyaHeader(enc([]byte(header)), "SLH-DSA-SHA2-128s") {
			t.Errorf("the header %s was accepted", header)
		}
	}
	// And through a whole iya token: a valid vector whose header gains a
	// duplicate member is refused.
	for _, v := range joseVectors(t) {
		if v.Expect != "valid" || jwsProviders[v.Alg].provider != joseIya {
			continue
		}
		parts := strings.Split(v.Token, ".")
		raw, _ := base64.RawURLEncoding.DecodeString(parts[0])
		doubled := strings.Replace(string(raw), "{", `{"alg":"`+v.Alg+`",`, 1)
		bad := v
		bad.Token = enc([]byte(doubled)) + "." + parts[1] + "." + parts[2]
		if joseVerifyVector(bad) {
			t.Fatalf("%s: a header with a duplicate alg verified", v.file)
		}
		return
	}
	t.Fatal("no iya vector")
}

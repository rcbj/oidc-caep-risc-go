// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build iyapep

package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rcbj/oidc-caep-risc-go"
)

// TestDemoFlowMatchesThePolicy walks the demo the way the browser check does.
// A signed-in page has the three tabs. Asking for a verification event is
// reported only when a log row carries the event, and the three protected
// calls move the PEP from 0 to 3 decisions (2 allowed, 1 refused). The other
// user, whose directory attribute attr1 is not abc123, is refused the
// attribute page. Reading an order stays permitted: that rule needs an acr,
// which both sign-ins have. Writing an order is refused for both.
//
// attr1 is not a claim. The local PEP asks the PDP's PIP, which answers from
// the subject id. The policy is the demo's orders policy: first-applicable,
// read of an order when acr is present, read of attribute-protected when
// attr1 is abc123, and deny otherwise.
func TestDemoFlowMatchesThePolicy(t *testing.T) {
	pdp := startOrdersPDP(t)
	keyPath := writePepKey(t)
	party, err := oidc.Create(map[string]any{
		"clientId":                "oidc-caep-demo",
		"clientSecret":            "test-secret",
		"redirectUri":             "http://localhost:3000/callback",
		"allowInsecure":           true,
		"signals":                 false,
		"dpop":                    "never",
		"par":                     "never",
		"tokenEndpointAuthMethod": "client_secret_basic",
		"scopes":                  "openid profile email",
		"metadata": map[string]any{
			"issuer":                                 pdp.url,
			"authorization_endpoint":                 pdp.url + "/authorize",
			"token_endpoint":                         pdp.url + "/oauth2/token",
			"response_types_supported":               []any{"code"},
			"subject_types_supported":                []any{"public"},
			"id_token_signing_alg_values_supported":  []any{"RS256"},
			"token_endpoint_auth_methods_supported":  []any{"client_secret_basic"},
			"code_challenge_methods_supported":       []any{"S256"},
		},
		"pep": map[string]any{
			"name":         "pep-oidc-go",
			"mode":         "local",
			"assertionKey": keyPath,
		},
	})
	if err != nil {
		t.Fatalf("relying party: %v", err)
	}
	t.Cleanup(party.Close)
	status := party.Pep().Status()
	if !status.HoldsPolicy || status.PolicyCount != 1 || status.Name != "pep-oidc-go" || status.LastError != "" {
		t.Fatalf("pep did not hold the orders policy: holds %v count %d name %s error %s", status.HoldsPolicy, status.PolicyCount, status.Name, status.LastError)
	}

	tx := startVerificationTransmitter(t, "oidc-caep-demo")
	application := &app{
		sessions: map[string]*session{},
		secret:   []byte("test-secret"),
		loaded:   true,
		rp:       party,
	}
	receiver, err := oidc.NewSignalsReceiver(tx.url, func([]string, oidc.SignalEvent) {}, oidc.ReceiverOptions{
		Headers:        func() map[string]string { return map[string]string{"authorization": "Bearer app-token"} },
		PollIntervalMs: 50,
		Log:            quietDemoLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver.On("*", application.rememberLiveEvent)
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(receiver.Stop)
	application.receiver = receiver

	for _, user := range []string{"oidc-demo-user", "oidc-demo-denied"} {
		login := &oidc.Login{
			Subject:           "urn:uuid:" + user,
			Issuer:            "https://localhost:8081",
			Email:             user + "@oidc-demo.test",
			Name:              "OIDC Demo " + user,
			PreferredUsername: user,
			TokenType:         "Bearer",
			AccessToken:       "tok-" + user,
			Claims:            map[string]any{"username": user, "acr": "mfa"},
		}
		if err := party.SessionStore().Set(user, login); err != nil {
			t.Fatal(err)
		}
		application.sessions[user] = &session{
			Login:    login,
			Userinfo: map[string]any{"email": login.Email, "name": login.Name},
			Expires:  float64(time.Now().Unix()) + 3600,
		}
	}

	for _, path := range []string{"/attribute-protected", "/orders/42"} {
		rec := get(application, path, "")
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "<h1>Sign in first</h1>") {
			t.Fatalf("signed out %s: %d %s", path, rec.Code, rec.Body.String())
		}
	}

	home := get(application, "/", "oidc-demo-user")
	requirePage(t, home, http.StatusOK, []string{
		"<h1>Signed in as oidc-demo-user</h1>",
		`role="tablist"`,
		`role="tab"`,
		">Identity<",
		">CAEP &amp; RISC events<",
		">Policy enforcement<",
		"<th>Subject</th><td>urn:uuid:oidc-demo-user</td>",
		"<th>Issuer</th><td>https://localhost:8081</td>",
		"<th>Username</th><td>oidc-demo-user</td>",
		"<th>acr</th><td>mfa</td>",
	})
	events := get(application, "/?tab=events", "oidc-demo-user")
	requirePage(t, events, http.StatusOK, []string{"Ask for a verification event", "No CAEP or RISC event yet."})
	if strings.Contains(events.Body.String(), `class="log-item"`) {
		t.Fatalf("an event row before the request: %s", events.Body.String())
	}
	requireCounts(t, get(application, "/?tab=pep", "oidc-demo-user").Body.String(), 0, 0, 0)

	asked := post(application, "/signals/verify", "oidc-demo-user")
	if asked.Code != http.StatusSeeOther || !strings.Contains(asked.Header().Get("Location"), "verify=sent") {
		t.Fatalf("verify: %d %s", asked.Code, asked.Header().Get("Location"))
	}
	reported := get(application, "/?tab=events", "oidc-demo-user")
	body := reported.Body.String()
	if reported.Code != http.StatusOK || strings.Count(body, `class="log-item"`) != 1 || !strings.Contains(body, oidc.Event["verification"]) {
		t.Fatalf("the verification event was not reported as a log row: %d %s", reported.Code, body)
	}

	attribute := get(application, "/attribute-protected", "oidc-demo-user")
	requirePage(t, attribute, http.StatusOK, []string{"<h1>Allowed</h1>", "your <code>attr1</code> is <code>abc123</code>"})
	order := get(application, "/orders/42", "oidc-demo-user")
	requirePage(t, order, http.StatusOK, []string{"<h1>Order 42</h1>", "The PEP permitted <code>read</code>."})
	write := post(application, "/orders/42", "oidc-demo-user")
	requirePage(t, write, http.StatusForbidden, []string{"<h1>Not allowed</h1>"})
	requireCounts(t, get(application, "/?tab=pep", "oidc-demo-user").Body.String(), 3, 2, 1)
	requireLiveCounts(t, application, "oidc-demo-user", 3, 2, 1)

	deniedHome := get(application, "/", "oidc-demo-denied")
	requirePage(t, deniedHome, http.StatusOK, []string{"<h1>Signed in as oidc-demo-denied</h1>", ">Policy enforcement<"})
	requireCounts(t, get(application, "/?tab=pep", "oidc-demo-denied").Body.String(), 3, 2, 1)
	deniedAttribute := get(application, "/attribute-protected", "oidc-demo-denied")
	requirePage(t, deniedAttribute, http.StatusForbidden, []string{"<h1>Not allowed</h1>"})
	deniedOrder := get(application, "/orders/42", "oidc-demo-denied")
	requirePage(t, deniedOrder, http.StatusOK, []string{"<h1>Order 42</h1>", "The PEP permitted <code>read</code>."})
	deniedWrite := post(application, "/orders/42", "oidc-demo-denied")
	requirePage(t, deniedWrite, http.StatusForbidden, []string{"<h1>Not allowed</h1>"})
	requireLiveCounts(t, application, "oidc-demo-denied", 6, 3, 3)
}

func requirePage(t *testing.T, rec *httptest.ResponseRecorder, status int, parts []string) {
	t.Helper()
	body := rec.Body.String()
	if rec.Code != status {
		t.Fatalf("status %d, want %d: %s", rec.Code, status, body)
	}
	for _, part := range parts {
		if !strings.Contains(body, part) {
			t.Fatalf("missing %q in %s", part, body)
		}
	}
}

func requireCounts(t *testing.T, body string, decisions, allowed, refused int) {
	t.Helper()
	for _, part := range []string{
		"<th>Decisions</th><td>" + fmt.Sprint(decisions) + "</td>",
		"<th>Allowed</th><td>" + fmt.Sprint(allowed) + "</td>",
		"<th>Denied</th><td>" + fmt.Sprint(refused) + "</td>",
		"<th>Policies held</th><td>1</td>",
		"<th>Name</th><td>pep-oidc-go</td>",
		`id="pep-decisions"`,
		`id="pep-cached-policy"`,
		`id="pep-the-pep"`,
		`id="pep-control-plane"`,
	} {
		if !strings.Contains(body, part) {
			t.Fatalf("missing %q in %s", part, body)
		}
	}
}

func requireLiveCounts(t *testing.T, application *app, sid string, decisions, allowed, refused int) {
	t.Helper()
	rec := get(application, "/live-status", sid)
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("live-status: %v %s", err, rec.Body.String())
	}
	pep, _ := doc["pep"].(map[string]any)
	if pep == nil || int(numberOf(pep["Decisions"])) != decisions || int(numberOf(pep["Allowed"])) != allowed || int(numberOf(pep["Refused"])) != refused {
		t.Fatalf("live-status counts: %s", rec.Body.String())
	}
}

func numberOf(value any) float64 {
	switch n := value.(type) {
	case float64:
		return n
	case json.Number:
		f, _ := n.Float64()
		return f
	default:
		return 0
	}
}

func get(application *app, path, sid string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if sid != "" {
		req.AddCookie(&http.Cookie{Name: cookieSession, Value: sid})
	}
	rec := httptest.NewRecorder()
	application.route(rec, req)
	return rec
}

func post(application *app, path, sid string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, nil)
	if sid != "" {
		req.AddCookie(&http.Cookie{Name: cookieSession, Value: sid})
	}
	rec := httptest.NewRecorder()
	application.route(rec, req)
	return rec
}

type quietDemoLog struct{}

func (quietDemoLog) Info(string)  {}
func (quietDemoLog) Warn(string)  {}
func (quietDemoLog) Error(string) {}

func writePepKey(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pep-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// ordersPDP is the slice of iya-sts the local PEP calls: a token, the policy
// pull, the attribute catalogue, the PIP, and the audit sink.
type ordersPDP struct {
	url    string
	server *httptest.Server
	mu     sync.Mutex
	seen   []string
}

func startOrdersPDP(t *testing.T) *ordersPDP {
	t.Helper()
	pdp := &ordersPDP{}
	pdp.server = httptest.NewServer(http.HandlerFunc(pdp.serve))
	pdp.url = pdp.server.URL
	t.Cleanup(pdp.server.Close)
	return pdp
}

func (p *ordersPDP) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	p.mu.Lock()
	p.seen = append(p.seen, r.Method+" "+r.URL.Path)
	p.mu.Unlock()
	if r.Method == http.MethodPost && r.URL.Path == "/oauth2/token" {
		writeJSON(w, 200, map[string]any{"access_token": "tok-xacml:pep", "token_type": "DPoP", "expires_in": 300})
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "DPoP ") || r.Header.Get("DPoP") == "" {
		writeJSON(w, 401, map[string]any{"error": "invalid_token"})
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/xacml/pep/register":
		writeJSON(w, 201, map[string]any{"registered": true, "name": "pep-oidc-go", "created": true})
	case r.Method == http.MethodPost && r.URL.Path == "/xacml/pep/heartbeat":
		writeJSON(w, 200, map[string]any{"acknowledged": true, "name": "pep-oidc-go", "syncToken": "p1", "current": true, "action": ""})
	case r.Method == http.MethodGet && r.URL.Path == "/xacml/pep/policies":
		if r.Header.Get("If-None-Match") == `"p1"` {
			w.Header().Set("ETag", `"p1"`)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"p1"`)
		writeJSON(w, 200, map[string]any{
			"syncToken": "p1",
			"root":      "orders",
			"policies":  []any{ordersPolicyDocument()},
			"withheld":  []any{},
			"note":      "",
		})
	case r.Method == http.MethodGet && r.URL.Path == "/xacml/pep/authzen-catalogue":
		if r.Header.Get("If-None-Match") == `"c1"` {
			w.Header().Set("ETag", `"c1"`)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"c1"`)
		writeJSON(w, 200, map[string]any{
			"syncToken": "c1",
			"realm":     "demo",
			"apiObject": nil,
			"rows": []any{map[string]any{
				"object": "subject", "property": "acr", "attributeId": "urn:example:acr",
			}},
			"leftOut": 0,
			"settings": map[string]any{
				"enabled": true, "resolveSubjectTypes": []any{"user"}, "batchEnabled": true,
				"maxEvaluations": 100, "maxBodyBytes": 65536, "returnReasons": false,
				"obligationsProfile": false, "tokenExchange": false,
				"tokenExchangeDetailTypes": []any{}, "tokenExchangeTokenTypes": []any{},
			},
			"note": "",
		})
	case r.Method == http.MethodPost && r.URL.Path == "/xacml/pip":
		value := "not-abc123"
		if strings.Contains(string(raw), ">oidc-demo-user<") {
			value = "abc123"
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, pipAttr1(value))
	case r.Method == http.MethodPost && r.URL.Path == "/admin-api/pep-audit":
		writeJSON(w, 200, map[string]any{"acknowledged": 1, "recorded": 1, "duplicates": 0, "ignored": 0, "recording": true})
	default:
		writeJSON(w, 404, map[string]any{"error": "not_found", "path": r.URL.Path})
	}
}

func ordersPolicyDocument() map[string]any {
	const (
		ns       = `xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"`
		xs       = "http://www.w3.org/2001/XMLSchema#string"
		action   = "urn:oasis:names:tc:xacml:3.0:attribute-category:action"
		resource = "urn:oasis:names:tc:xacml:3.0:attribute-category:resource"
		subject  = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
		match    = "urn:oasis:names:tc:xacml:1.0:function:string-equal"
	)
	equals := func(category, id, value string) string {
		return `<Match MatchId="` + match + `"><AttributeValue DataType="` + xs + `">` + value + `</AttributeValue><AttributeDesignator Category="` + category + `" AttributeId="` + id + `" DataType="` + xs + `" MustBePresent="false"/></Match>`
	}
	readOrder := `<Rule RuleId="readOrder" Effect="Permit"><Target><AnyOf><AllOf>` +
		equals(action, "urn:oasis:names:tc:xacml:1.0:action:action-id", "read") +
		equals(resource, "urn:sts:xacml:authzen:resource-type", "order") +
		`</AllOf></AnyOf></Target><Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:integer-greater-than"><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-bag-size"><AttributeDesignator Category="` + subject + `" AttributeId="urn:example:acr" DataType="` + xs + `" MustBePresent="false"/></Apply><AttributeValue DataType="http://www.w3.org/2001/XMLSchema#integer">0</AttributeValue></Apply></Condition></Rule>`
	readAttr := `<Rule RuleId="readAttributeProtected" Effect="Permit"><Target><AnyOf><AllOf>` +
		equals(action, "urn:oasis:names:tc:xacml:1.0:action:action-id", "read") +
		equals(resource, "urn:sts:xacml:authzen:resource-type", "attribute-protected") +
		`</AllOf></AnyOf></Target><Condition><Apply FunctionId="urn:oasis:names:tc:xacml:1.0:function:string-is-in"><AttributeValue DataType="` + xs + `">abc123</AttributeValue><AttributeDesignator Category="` + subject + `" AttributeId="urn:sts:xacml:attribute:attr1" DataType="` + xs + `" MustBePresent="false"/></Apply></Condition></Rule>`
	document := `<Policy ` + ns + ` PolicyId="urn:example:pepdemo-orders" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable"><Target/>` +
		readOrder + readAttr + `<Rule RuleId="otherwise" Effect="Deny"/></Policy>`
	return map[string]any{
		"name": "orders", "policyId": "urn:example:pepdemo-orders", "kind": "Policy", "version": "1.0",
		"combiningAlgId": "urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable",
		"isRoot":         true, "description": "", "document": document,
	}
}

func pipAttr1(value string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>` +
		`<PIPResponse xmlns="urn:sts:xacml:pip:1.0"><Attributes xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" Category="urn:oasis:names:tc:xacml:1.0:subject-category:access-subject">` +
		`<Attribute AttributeId="urn:sts:xacml:attribute:attr1" IncludeInResult="false"><AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">` + value + `</AttributeValue></Attribute>` +
		`</Attributes></PIPResponse>`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	payload, _ := json.Marshal(value)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

// verificationTransmitter is the slice of a Shared Signals transmitter the
// demo's verify button calls. The verification request queues one SET, and
// the receiver's poll delivers it.
type verificationTransmitter struct {
	url    string
	aud    string
	server *httptest.Server
	key    *rsa.PrivateKey
	jwk    map[string]any
	mu     sync.Mutex
	queue  map[string]string
	order  []string
}

func startVerificationTransmitter(t *testing.T, aud string) *verificationTransmitter {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tx := &verificationTransmitter{
		aud:   aud,
		key:   key,
		jwk:   rsaPublicJWK(&key.PublicKey, "k1"),
		queue: map[string]string{},
	}
	tx.server = httptest.NewServer(http.HandlerFunc(tx.serve))
	tx.url = tx.server.URL
	t.Cleanup(tx.server.Close)
	return tx
}

func (tx *verificationTransmitter) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	open := r.URL.Path == "/.well-known/ssf-configuration" || r.URL.Path == "/jwks"
	if !open && r.Header.Get("Authorization") != "Bearer app-token" {
		writeJSON(w, 401, map[string]any{"error": "invalid_token"})
		return
	}
	switch {
	case r.URL.Path == "/.well-known/ssf-configuration":
		writeJSON(w, 200, map[string]any{
			"issuer":                     tx.url,
			"jwks_uri":                   tx.url + "/jwks",
			"configuration_endpoint":     tx.url + "/ssf/stream",
			"verification_endpoint":      tx.url + "/ssf/verify",
			"delivery_methods_supported": []string{"urn:ietf:rfc:8936"},
		})
	case r.URL.Path == "/jwks":
		writeJSON(w, 200, map[string]any{"keys": []any{tx.jwk}})
	case r.URL.Path == "/ssf/stream" && r.Method == http.MethodGet:
		writeJSON(w, 200, []any{})
	case r.URL.Path == "/ssf/stream" && r.Method == http.MethodPost:
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		delivery, _ := doc["delivery"].(map[string]any)
		method, _ := delivery["method"].(string)
		writeJSON(w, 201, map[string]any{
			"stream_id":        "ssf-demo",
			"iss":              tx.url,
			"aud":              tx.aud,
			"delivery":         map[string]any{"method": method, "endpoint_url": tx.url + "/ssf/poll/ssf-demo"},
			"events_requested": doc["events_requested"],
			"events_delivered": doc["events_requested"],
		})
	case r.URL.Path == "/ssf/stream" && r.Method == http.MethodPatch:
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		doc["delivery"] = map[string]any{"method": "urn:ietf:rfc:8936", "endpoint_url": tx.url + "/ssf/poll/ssf-demo"}
		doc["events_delivered"] = doc["events_requested"]
		writeJSON(w, 200, doc)
	case r.URL.Path == "/ssf/verify" && r.Method == http.MethodPost:
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		state, _ := doc["state"].(string)
		tx.enqueue(state)
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(r.URL.Path, "/ssf/poll/"):
		var doc struct {
			Ack []string `json:"ack"`
		}
		_ = json.Unmarshal(raw, &doc)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(tx.poll(doc.Ack))
	default:
		writeJSON(w, 404, map[string]any{"error": "not_found"})
	}
}

func (tx *verificationTransmitter) enqueue(state string) {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	jti := fmt.Sprintf("%x", buf)
	payload := map[string]any{
		"iss": tx.url,
		"aud": tx.aud,
		"jti": jti,
		"iat": time.Now().Unix(),
		"events": map[string]any{
			oidc.Event["verification"]: map[string]any{"state": state},
		},
	}
	token := signSET(payload, tx.key)
	tx.mu.Lock()
	tx.queue[jti] = token
	tx.order = append(tx.order, jti)
	tx.mu.Unlock()
}

func (tx *verificationTransmitter) poll(ack []string) []byte {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	for _, jti := range ack {
		delete(tx.queue, jti)
	}
	var b strings.Builder
	b.WriteString(`{"sets":{`)
	first := true
	for _, jti := range tx.order {
		token, ok := tx.queue[jti]
		if !ok {
			continue
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		jb, _ := json.Marshal(jti)
		tb, _ := json.Marshal(token)
		b.Write(jb)
		b.WriteByte(':')
		b.Write(tb)
	}
	b.WriteString(`},"moreAvailable":false}`)
	return []byte(b.String())
}

func signSET(payload map[string]any, key *rsa.PrivateKey) string {
	header := map[string]any{"alg": "RS256", "kid": "k1", "typ": "secevent+jwt"}
	hb, _ := json.Marshal(header)
	pb, _ := json.Marshal(payload)
	h := base64.RawURLEncoding.EncodeToString(hb)
	p := base64.RawURLEncoding.EncodeToString(pb)
	sum := sha256.Sum256([]byte(h + "." + p))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func rsaPublicJWK(key *rsa.PublicKey, kid string) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		"kid": kid,
		"alg": "RS256",
		"use": "sig",
	}
}

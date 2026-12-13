// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build iyapep

package oidc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rcbj/iya-pep-go"
)

func writeECKey(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return writePEM(t, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
}

func writePEM(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func certPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pep-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func pepSection(t *testing.T, extra map[string]any) map[string]any {
	t.Helper()
	section := map[string]any{
		"name":                "pep-demo",
		"mode":                "local",
		"assertionKey":        writeECKey(t),
		"pollIntervalMs":      60000,
		"fallbackPollMs":      60000,
		"heartbeatIntervalMs": 60000,
		"timeoutMs":           200,
		"signals":             false,
	}
	for key, value := range extra {
		if value == nil {
			delete(section, key)
			continue
		}
		section[key] = value
	}
	return section
}

func resolveDoc(over map[string]any) map[string]any {
	doc := map[string]any{
		"clientId":     "app",
		"clientSecret": "secret",
		"redirectUri":  "https://app.example/callback",
		"metadataUrl":  "https://idp.example/.well-known/openid-configuration",
		"issuer":       "https://idp.example",
	}
	for key, value := range over {
		doc[key] = value
	}
	return doc
}

type memLog struct {
	mu    sync.Mutex
	lines []string
}

func (m *memLog) Info(string) {}
func (m *memLog) Warn(message string) {
	m.mu.Lock()
	m.lines = append(m.lines, message)
	m.mu.Unlock()
}
func (m *memLog) Error(message string) { m.Warn(message) }
func (m *memLog) text() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.lines, "\n")
}

type errStore struct{}

func (errStore) Get(string) (*Login, error) { return nil, errCode("session", "store down") }
func (errStore) Set(string, *Login) error   { return nil }
func (errStore) Delete(string) error        { return nil }

func TestPEMThumbprintMatchesTheDPoPThumbprint(t *testing.T) {
	key, err := newDPoPKey("", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	thumb, ok := pep.PEMThumbprint(key.pem)
	if !ok || thumb != key.jkt {
		t.Fatalf("thumb %q ok %v jkt %s", thumb, ok, key.jkt)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = public
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	edPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if _, ok := pep.PEMThumbprint(edPEM); ok {
		t.Fatal("an Ed25519 key is not a PEP thumbprint, so it is not compared")
	}
}

func TestResolveKeepsThePepSection(t *testing.T) {
	_, err := ResolveConfig(resolveDoc(map[string]any{
		"signals": false,
		"pep":     "no",
	}), t.TempDir())
	wantErr(t, err, "pep must be an object")
	_, err = ResolveConfig(resolveDoc(map[string]any{
		"signals": false,
		"ssf":     map[string]any{"addSubjects": "yes", "transmitter": "https://tx.example"},
	}), t.TempDir())
	wantErr(t, err, "ssf.addSubjects must be true or false")

	off, err := ResolveConfig(resolveDoc(map[string]any{
		"signals": false,
		"ssf":     map[string]any{"addSubjects": false, "transmitter": "https://tx.example"},
		"pep": map[string]any{
			"name": "pep-demo", "assertionKey": "k.pem", "extra": true,
		},
		"nope":  1,
		"tlsCa": "-----BEGIN CERTIFICATE-----\nnot-a-cert",
	}), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if off["nope"] != nil || off["ssf"] != nil {
		t.Fatalf("dropped keys stayed: %#v", off)
	}
	section, _ := off["pep"].(map[string]any)
	if section["name"] != "pep-demo" || section["extra"] != true {
		t.Fatalf("pep section %#v", section)
	}
	if _, injected := section["signals"]; injected {
		t.Fatal("omitted signals was written into the stored section")
	}
	if _, injected := section["tlsCa"]; injected {
		t.Fatal("tlsCa was written into the stored section")
	}

	on, err := ResolveConfig(resolveDoc(map[string]any{
		"ssf": map[string]any{"addSubjects": false, "transmitter": "https://tx.example", "pollIntervalMs": 60000},
	}), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ssf, _ := on["ssf"].(map[string]any)
	if ssf["addSubjects"] != false || ssf["transmitter"] != "https://tx.example" {
		t.Fatalf("ssf %#v", ssf)
	}
}

func TestPepKeyMustBeItsOwn(t *testing.T) {
	stub := startProvider(t)
	same := writePEM(t, clientPEM)
	_, err := Create(stub.config(map[string]any{
		"tokenEndpointAuthMethod": "private_key_jwt",
		"clientSecret":            nil,
		"privateKeyPem":           clientPEM,
		"pep":                     pepSection(t, map[string]any{"assertionKey": same}),
	}))
	wantErr(t, err, ownKeyMessage)

	ecPath := writeECKey(t)
	ecText, readErr := os.ReadFile(ecPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	stub.dpopAlgs = []string{"ES256"}
	_, err = Create(stub.config(map[string]any{
		"dpopKey": string(ecText),
		"pep":     pepSection(t, map[string]any{"assertionKey": ecPath}),
	}))
	wantErr(t, err, dpopKeyMessage)
}

func TestPepStartsFromTheSection(t *testing.T) {
	stub := startProvider(t)
	none := mustCreate(t, stub.config(map[string]any{"signals": false}))
	if none.Pep() != nil {
		t.Fatal("no section still built a PEP")
	}
	missing := none.Decide(&Login{Subject: "user-1"}, pep.Access{}.Of("read", "order", "1"), nil)
	if missing.IsPermit() || missing.HTTPStatus() != 403 || missing.Kind() != pep.KindUnavailable || !strings.Contains(missing.Why(), "no pep section is configured") {
		t.Fatalf("no section: %+v", missing)
	}

	quiet := pepSection(t, map[string]any{"signals": nil})
	off := mustCreate(t, stub.config(map[string]any{"signals": false, "pep": quiet}))
	if off.Pep() == nil || off.Pep().Status().EventStream != pep.EventStreamNone {
		t.Fatalf("signals followed the library: %v", off.Pep())
	}
	if _, stored := asMap(off.Config()["pep"]); stored {
		if _, named := asMap(off.Config()["pep"]); named {
			section, _ := asMap(off.Config()["pep"])
			if _, injected := section["signals"]; injected {
				t.Fatal("stored section gained signals")
			}
		}
	}
	held := off.Pep().Decide(pep.Subject{}.User("user-1", nil), pep.Access{}.Of("read", "order", "1"))
	if held.IsPermit() || held.HTTPStatus() != 403 || !strings.Contains(held.Why(), "no policy is held yet") {
		t.Fatalf("no policy: %+v", held)
	}
	gone := off.DecideSession("missing", pep.Access{}.Of("read", "order", "1"))
	if gone.IsPermit() || gone.Kind() != pep.KindDeny || gone.Why() != "no signed-in session" {
		t.Fatalf("missing session: %+v", gone)
	}
	off.SetSessionStore(errStore{})
	failed := off.DecideSession("missing", pep.Access{}.Of("read", "order", "1"))
	if failed.IsPermit() || failed.Kind() != pep.KindUnavailable || !strings.Contains(failed.Why(), "store down") {
		t.Fatalf("store: %+v", failed)
	}

	on := mustCreate(t, stub.config(map[string]any{"pep": pepSection(t, map[string]any{"signals": nil})}))
	if on.Pep().Config().Application != testClient || on.Pep().Config().PDPURL != stub.url {
		t.Fatalf("application %q pdp %q issuer %q", on.Pep().Config().Application, on.Pep().Config().PDPURL, stub.url)
	}
	if on.Pep().Config().Signals != true || on.Pep().Status().EventStream != pep.EventStreamDown {
		t.Fatalf("omitted signals: %+v stream %s", on.Pep().Config().Signals, on.Pep().Status().EventStream)
	}
	sectionOn, _ := asMap(on.Config()["pep"])
	if _, named := sectionOn["signals"]; named {
		t.Fatal("stored section gained signals")
	}

	ca := certPEM(t)
	inherited := mustCreate(t, stub.config(map[string]any{
		"tlsCa": ca,
		"pep":   pepSection(t, map[string]any{"signals": false}),
	}))
	if inherited.Pep().Config().TLSCA != ca {
		t.Fatal("a PEM tlsCa was not inherited")
	}
	section, _ := asMap(inherited.Config()["pep"])
	if _, named := section["tlsCa"]; named {
		t.Fatal("inherited tlsCa was written into the stored section")
	}
	resolvedPath, err := ResolveConfig(stub.config(map[string]any{
		"signals": false,
		"tlsCa":   "generated/idp-ca.pem",
		"pep":     pepSection(t, map[string]any{"signals": false}),
	}), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, kept := resolvedPath["tlsCa"]; kept {
		t.Fatal("a missing tlsCa path was kept")
	}
	pathOnly := mustCreate(t, resolvedPath)
	if pathOnly.Pep().Config().TLSCA != "" {
		t.Fatalf("a path tlsCa was inherited: %q", pathOnly.Pep().Config().TLSCA)
	}

	central := mustCreate(t, stub.config(map[string]any{
		"signals": false,
		"pep": pepSection(t, map[string]any{
			"mode": "central", "permitCacheMs": 0, "signals": false,
		}),
	}))
	if central.Pep().Config().Mode != pep.ModeCentral || central.Pep().Config().PermitCacheMS != 0 {
		t.Fatalf("mode %s cache %d", central.Pep().Config().Mode, central.Pep().Config().PermitCacheMS)
	}
	_, err = Create(stub.config(map[string]any{
		"signals": false,
		"pep":     pepSection(t, map[string]any{"mode": "central", "permitCacheMs": 60001}),
	}))
	wantErr(t, err, "pep.permitCacheMs must be at most 60000")
	_, err = Create(stub.config(map[string]any{
		"signals": false,
		"pep":     pepSection(t, map[string]any{"notASetting": true}),
	}))
	wantErr(t, err, "is not a setting")
	_, err = Create(stub.config(map[string]any{"pep": "no"}))
	wantErr(t, err, "pep must be an object")

	down := mustCreate(t, stub.config(map[string]any{
		"signals": false,
		"pep": pepSection(t, map[string]any{
			"pdpUrl": "http://127.0.0.1:1", "timeoutMs": 200, "signals": false,
		}),
	}))
	asked := down.Decide(&Login{Subject: "user-1"}, pep.Access{}.Of("read", "order", "9"), nil)
	if asked.IsPermit() || asked.HTTPStatus() != 403 {
		t.Fatalf("unreachable: %+v", asked)
	}
}

func eventListHas(value any, want string) bool {
	list, ok := asStringList(value)
	return ok && containsString(list, want)
}

func subjectMap(call subjectCall) map[string]any {
	sub, _ := call.body["subject"].(map[string]any)
	return sub
}

func callsWith(calls []subjectCall, suffix string) []subjectCall {
	var out []subjectCall
	for _, call := range calls {
		if strings.HasSuffix(call.path, suffix) {
			out = append(out, call)
		}
	}
	return out
}

func newPepReceiver(t *testing.T, tx *transmitter, over map[string]any, log Logger) (*RelyingParty, *SignalsReceiver) {
	t.Helper()
	stub := startProvider(t)
	section := pepSection(t, map[string]any{"signals": nil})
	cfg := map[string]any{
		"ssf": map[string]any{"transmitter": tx.url, "pollIntervalMs": 60000},
		"pep": section,
	}
	for key, value := range over {
		if key == "pep" || key == "ssf" {
			cfg[key] = value
			continue
		}
		cfg[key] = value
	}
	if log == nil {
		log = quietLog{}
	}
	rp := mustCreate(t, stub.config(cfg))
	receiver, err := NewSignalsReceiver(tx.url, func([]string, SignalEvent) {}, ReceiverOptions{
		Client:         rp,
		PollIntervalMs: 60000,
		Log:            log,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(receiver.Stop)
	return rp, receiver
}

func TestReceiverAddsSubjectsAndThePolicyEvent(t *testing.T) {
	tx := startTransmitter(t)
	tx.subjects = true
	tx.extraBearer = "Bearer cc-token"
	rp, receiver := newPepReceiver(t, tx, nil, nil)
	receiver.Track(map[string]any{"local_id": "early", "person": "urn:uuid:early", "email": "early@example.com"})
	if len(tx.calls()) != 0 {
		t.Fatalf("track before start called the transmitter: %#v", tx.calls())
	}
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	if !eventListHas(receiver.Stream()["events_requested"], pep.PoliciesChangedEvent) {
		t.Fatalf("events %#v", receiver.Stream()["events_requested"])
	}
	if rp.Pep().Status().EventStream != pep.EventStreamRequested {
		t.Fatal(rp.Pep().Status().EventStream)
	}
	adds := callsWith(tx.calls(), "/add")
	if len(adds) < 2 {
		t.Fatalf("adds %#v", tx.calls())
	}
	var opaque, early int
	for _, call := range adds {
		sub := subjectMap(call)
		if sub["format"] == "opaque" && sub["id"] == rp.Pep().Config().Application && call.body["verified"] == true {
			opaque++
		}
		if sub["format"] == "iss_sub" && sub["sub"] == "urn:uuid:early" && sub["iss"] == tx.url {
			early++
		}
	}
	if opaque != 1 || early != 1 {
		t.Fatalf("opaque %d early %d in %#v", opaque, early, tx.calls())
	}
	receiver.Track(map[string]any{"local_id": "a1", "person": "urn:uuid:alice", "email": "Alice@Example.com"})
	receiver.Track(map[string]any{"local_id": "a2", "person": "urn:uuid:alice", "email": "Alice@Example.com"})
	before := len(callsWith(tx.calls(), "/remove"))
	receiver.Untrack("a1")
	if len(callsWith(tx.calls(), "/remove")) != before {
		t.Fatal("the second session removed the subject")
	}
	receiver.Untrack("a2")
	removes := callsWith(tx.calls(), "/remove")
	if len(removes) != before+1 || subjectMap(removes[len(removes)-1])["sub"] != "urn:uuid:alice" {
		t.Fatalf("removes %#v", removes)
	}
	for _, call := range removes {
		if subjectMap(call)["format"] == "opaque" {
			t.Fatal("the application subject was removed")
		}
	}
	receiver.Track(map[string]any{"local_id": "mail", "email": "A@X.com"})
	found := false
	for _, call := range callsWith(tx.calls(), "/add") {
		sub := subjectMap(call)
		if sub["format"] == "email" && sub["email"] == "a@x.com" && call.body["verified"] == true {
			found = true
		}
	}
	if !found {
		t.Fatalf("email %#v", tx.calls())
	}

	tx.deliver(pep.PoliciesChangedEvent, map[string]any{"format": "iss_sub", "iss": tx.url, "sub": "urn:uuid:alice"}, map[string]any{"pep": "pep-demo"}, nil, "", "")
	if _, err := receiver.PollOnce(); err != nil {
		t.Fatal(err)
	}
	if rp.Pep().Status().EventsReceived < 1 {
		t.Fatal(rp.Pep().Status().EventsReceived)
	}
}

func TestPersonWithoutAnIssuerIsNotAdded(t *testing.T) {
	tx := startTransmitter(t)
	tx.subjects = true
	tx.extraBearer = "Bearer cc-token"
	tx.blankIssuer = true
	_, receiver := newPepReceiver(t, tx, nil, nil)
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	receiver.Track(map[string]any{"local_id": "p", "person": "urn:uuid:p", "email": "p@example.com"})
	for _, call := range callsWith(tx.calls(), "/add") {
		sub := subjectMap(call)
		if sub["format"] == "iss_sub" || sub["format"] == "email" {
			t.Fatalf("person without an issuer was added: %#v", call.body)
		}
	}
}

func TestAddSubjectsFalseStillRequestsThePolicyEvent(t *testing.T) {
	tx := startTransmitter(t)
	tx.subjects = true
	tx.extraBearer = "Bearer cc-token"
	_, receiver := newPepReceiver(t, tx, map[string]any{
		"ssf": map[string]any{"transmitter": tx.url, "pollIntervalMs": 60000, "addSubjects": false},
	}, nil)
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	receiver.Track(map[string]any{"local_id": "p", "person": "urn:uuid:p"})
	if len(tx.calls()) != 0 {
		t.Fatalf("subject calls %#v", tx.calls())
	}
	if !eventListHas(receiver.Stream()["events_requested"], pep.PoliciesChangedEvent) {
		t.Fatalf("events %#v", receiver.Stream()["events_requested"])
	}
}

func TestReusedStreamIsPatchedAndABareStreamIsLeft(t *testing.T) {
	tx := startTransmitter(t)
	tx.extraBearer = "Bearer cc-token"
	tx.mu.Lock()
	tx.streams = []map[string]any{{
		"stream_id":        "s9",
		"delivery":         map[string]any{"method": pollMethod, "endpoint_url": tx.url + "/ssf/poll/s9"},
		"events_requested": []any{Event["sessionRevoked"]},
		"events_delivered": []any{Event["sessionRevoked"]},
	}}
	tx.mu.Unlock()
	rp, receiver := newPepReceiver(t, tx, nil, nil)
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	tx.mu.Lock()
	patches := tx.patches
	created := tx.created
	tx.mu.Unlock()
	if created != 0 || patches != 1 {
		t.Fatalf("created %d patches %d", created, patches)
	}
	if !eventListHas(receiver.Stream()["events_delivered"], pep.PoliciesChangedEvent) {
		t.Fatalf("delivered %#v", receiver.Stream()["events_delivered"])
	}
	if rp.Pep().Status().EventStream != pep.EventStreamRequested {
		t.Fatal(rp.Pep().Status().EventStream)
	}
	receiver.Stop()

	bareTx := startTransmitter(t)
	bareTx.extraBearer = "Bearer cc-token"
	bareTx.mu.Lock()
	bareTx.streams = []map[string]any{{
		"stream_id": "s9",
		"delivery":  map[string]any{"method": pollMethod, "endpoint_url": bareTx.url + "/ssf/poll/s9"},
	}}
	bareTx.mu.Unlock()
	bareRP, bare := newPepReceiver(t, bareTx, nil, nil)
	if err := bare.Start(); err != nil {
		t.Fatal(err)
	}
	bareTx.mu.Lock()
	patches = bareTx.patches
	created = bareTx.created
	bareTx.mu.Unlock()
	if created != 0 || patches != 0 {
		t.Fatalf("bare created %d patches %d stream %#v", created, patches, bare.Stream())
	}
	if _, present := bare.Stream()["events_requested"]; present {
		t.Fatalf("bare stream gained events_requested: %#v", bare.Stream())
	}
	if bareRP.Pep().Status().EventStream != pep.EventStreamRequested {
		t.Fatal(bareRP.Pep().Status().EventStream)
	}
}

func TestARefusedPatchIsLoggedAndTheReceiverStarts(t *testing.T) {
	tx := startTransmitter(t)
	tx.extraBearer = "Bearer cc-token"
	tx.patchStatus = 403
	tx.mu.Lock()
	tx.streams = []map[string]any{{
		"stream_id":        "s9",
		"delivery":         map[string]any{"method": pollMethod, "endpoint_url": tx.url + "/ssf/poll/s9"},
		"events_requested": []any{Event["sessionRevoked"]},
		"events_delivered": []any{Event["sessionRevoked"]},
	}}
	tx.mu.Unlock()
	log := &memLog{}
	rp, receiver := newPepReceiver(t, tx, nil, log)
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.text(), "answered 403") {
		t.Fatalf("log %q", log.text())
	}
	if rp.Pep().Status().EventStream != pep.EventStreamExcluded {
		t.Fatal(rp.Pep().Status().EventStream)
	}
}

func TestPollFailureMarksTheStreamDown(t *testing.T) {
	tx := startTransmitter(t)
	tx.extraBearer = "Bearer cc-token"
	rp, receiver := newPepReceiver(t, tx, nil, nil)
	if err := receiver.Start(); err != nil {
		t.Fatal(err)
	}
	if rp.Pep().Status().EventStream != pep.EventStreamRequested {
		t.Fatal(rp.Pep().Status().EventStream)
	}
	tx.mu.Lock()
	tx.pollStatus = 500
	tx.mu.Unlock()
	if _, err := receiver.PollOnce(); err == nil {
		t.Fatal("a failed poll returned no error")
	}
	if rp.Pep().Status().EventStream != pep.EventStreamDown {
		t.Fatal(rp.Pep().Status().EventStream)
	}
	tx.mu.Lock()
	tx.pollStatus = 0
	tx.mu.Unlock()
	if _, err := receiver.PollOnce(); err != nil {
		t.Fatal(err)
	}
	if rp.Pep().Status().EventStream != pep.EventStreamRequested {
		t.Fatal(rp.Pep().Status().EventStream)
	}
	receiver.Stop()
	if rp.Pep().Status().EventStream != pep.EventStreamDown {
		t.Fatal(rp.Pep().Status().EventStream)
	}
}

func TestConfigurePep(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Fatal("python3 is not on PATH; run the suite with docker build --target test .")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatal("openssl is not on PATH; run the suite with docker build --target test .")
	}
	script := `
import json, os, sys, tempfile
sys.path.insert(0, "scripts")
import configure_iya_sts as cfg
bare = cfg.parse_args(["--pep"])
central = cfg.parse_args(["--pep", "central", "--dry-run"])
flag = cfg.parse_args(["--pep", "--dry-run"])
assert bare["pep"] == "local" and bare["dryRun"] is False, bare
assert central["pep"] == "central" and central["dryRun"] is True, central
assert flag["pep"] == "local" and flag["dryRun"] is True, flag
# Each language's demo has its own PEP account: a shared one is re-bound by whichever installs last.
assert cfg.PEP_NAME == "pep-oidc-caep-risc-go-demo", cfg.PEP_NAME
assert bare["pepName"] == cfg.PEP_NAME, bare
policy = cfg.orders_policy()
assert "urn:example:acr" in policy and 'attr1 == "abc123"' in policy and "deny" in policy, policy
fd, path = tempfile.mkstemp(suffix=".json")
os.close(fd)
with open(path, "w", encoding="utf-8") as out:
    json.dump({"clientId": "app", "pep": {"heartbeatIntervalMs": 30000, "clientId": "sts-remote-pep"}}, out)
cfg.write_pep_section(path, "pep-oidc-caep-risc-go-demo", "local")
written = json.load(open(path, encoding="utf-8"))
section = written["pep"]
assert section["heartbeatIntervalMs"] == 30000, section
assert section["clientId"] == "sts-remote-pep", section
assert section["assertionKey"] == cfg.PEP_KEY_IN_SECTION, section
assert section["name"] == "pep-oidc-caep-risc-go-demo" and section["mode"] == "local", section
key = os.path.join(tempfile.mkdtemp(), "pep-key.pem")
cfg.make_pep_key(key)
mode = os.stat(key).st_mode & 0o777
assert mode == 0o600, oct(mode)
csr = cfg.pep_csr(key, "pep-oidc-caep-risc-go-demo")
csr_path = key + ".csr"
with open(csr_path, "w", encoding="utf-8") as out:
    out.write(csr)
print(csr_path)
`
	cmd := exec.Command("python3", "-c", script)
	cmd.Dir = "."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	csrPath := strings.TrimSpace(string(out))
	subject, err := exec.Command("openssl", "req", "-in", csrPath, "-noout", "-subject").CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	text := string(subject)
	if !strings.Contains(text, "pep-oidc-caep-risc-go-demo") || strings.Contains(strings.ToLower(text), "localhost") {
		t.Fatalf("subject %s", text)
	}
	_ = os.Remove(csrPath)
}

// pep_hook.go keeps the event type and the stream states as strings so that
// a build without the tag does not import the package; they must be its.
func TestHookConstantsAreThePackages(t *testing.T) {
	if policiesChangedEvent != pep.PoliciesChangedEvent {
		t.Fatal(policiesChangedEvent)
	}
	for mine, theirs := range map[string]pep.EventStream{
		pepStreamRequested: pep.EventStreamRequested,
		pepStreamExcluded:  pep.EventStreamExcluded,
		pepStreamDown:      pep.EventStreamDown,
	} {
		if mine != string(theirs) {
			t.Fatal(mine, theirs)
		}
	}
}

// A claim the PEP cannot send makes the decision Unavailable, never a
// Permit decided on a subject that lost its claims.
func TestAClaimThatCannotBeSentIsUnavailable(t *testing.T) {
	stub := startProvider(t)
	rp := mustCreate(t, stub.config(map[string]any{"signals": false, "pep": pepSection(t, map[string]any{"signals": nil})}))
	t.Cleanup(rp.Close)
	decision := rp.Decide(&Login{Subject: "user-1"}, pep.Access{}.Of("read", "order", "1"), map[string]any{"bad": make(chan int)})
	if decision.Kind() != pep.KindUnavailable || !strings.Contains(decision.Why(), "cannot be sent") {
		t.Fatalf("%+v", decision)
	}
}

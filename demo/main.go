// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rcbj/oidc-caep-risc-go"
)

//go:embed public/styles.css public/app.js
var assets embed.FS

const (
	cookieSession = "oidc_caep_risc_go_sid"
	cookieTxn     = "oidc_caep_risc_go_txn"
)

type session struct {
	Login    *oidc.Login
	Userinfo map[string]any
	Expires  float64
}

type liveEvent struct {
	Type string  `json:"type"`
	JTI  *string `json:"jti"`
}

type app struct {
	mu            sync.Mutex
	sessions      map[string]*session
	secret        []byte
	secureCookies bool
	configPath    string
	publicURL     string
	publicGiven   bool
	rp            *oidc.RelyingParty
	rpErr         error
	loaded        bool
	receiver      *oidc.SignalsReceiver
	receiverState string
	events        []liveEvent
}

func main() {
	fs := flag.NewFlagSet("oidc-caep-risc-demo", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	publicURL := fs.String("public-url", "", "origin that replaces loopback redirects")
	configFlag := fs.String("config", "", "path to oidc.json")
	if err := fs.Parse(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	path := os.Getenv("OIDC_CONFIG")
	if *configFlag != "" {
		path = *configFlag
		_ = os.Setenv("OIDC_CONFIG", path)
	}
	if path == "" {
		path = "demo/oidc.json"
	}
	given := os.Getenv("PUBLIC_URL") != "" || os.Getenv("OIDC_PUBLIC_URL_GIVEN") != ""
	public := os.Getenv("PUBLIC_URL")
	if *publicURL != "" {
		public = strings.TrimRight(*publicURL, "/")
		given = true
	}
	secret := []byte(os.Getenv("SESSION_SECRET"))
	if len(secret) == 0 {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}
	application := &app{
		sessions:      map[string]*session{},
		secret:        secret,
		secureCookies: true,
		configPath:    path,
		publicURL:     public,
		publicGiven:   given,
		receiverState: "",
	}
	port := envPort()
	if raw, err := os.ReadFile(path); err == nil {
		doc := map[string]any{}
		if json.Unmarshal(raw, &doc) == nil {
			applyRedirects(doc, port, application.publicURL, application.publicGiven)
			redirect := sprint(doc["redirectUri"])
			if redirect == "" {
				redirect = sprint(doc["redirect_uri"])
			}
			if redirect == "" {
				redirect = "http://localhost/"
			}
			if parsed, err := url.Parse(redirect); err == nil {
				host := parsed.Hostname()
				application.secureCookies = parsed.Scheme == "https" || host == "localhost" || host == "127.0.0.1"
			}
		}
	} else {
		fmt.Fprintf(os.Stderr, "cannot read configuration: %v\n", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", application.route)
	server := &http.Server{Addr: fmt.Sprintf("0.0.0.0:%d", port), Handler: mux}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	fmt.Printf("oidc-caep-risc-go demo on port %d\n", port)
	err := server.ListenAndServe()
	application.stopBackground()
	if err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func envPort() int {
	raw := strings.TrimSpace(os.Getenv("PORT"))
	if raw == "" {
		return 3000
	}
	var port int
	if _, err := fmt.Sscan(raw, &port); err != nil || port < 1 || port > 65535 || fmt.Sprint(port) != raw {
		return 3000
	}
	return port
}

func applyRedirects(raw map[string]any, port int, public string, given bool) {
	redirect := sprint(raw["redirectUri"])
	if redirect == "" {
		redirect = sprint(raw["redirect_uri"])
	}
	post := sprint(raw["postLogoutRedirectUri"])
	if post == "" {
		post = sprint(raw["post_logout_redirect_uri"])
	}
	movedR, movedP := redirectsFor(redirect, post, public, given, port)
	if raw["redirectUri"] != nil || raw["redirect_uri"] == nil {
		raw["redirectUri"] = movedR
	} else {
		raw["redirect_uri"] = movedR
	}
	if raw["postLogoutRedirectUri"] != nil || raw["post_logout_redirect_uri"] != nil || post != "" {
		if raw["post_logout_redirect_uri"] != nil && raw["postLogoutRedirectUri"] == nil {
			raw["post_logout_redirect_uri"] = movedP
		} else {
			raw["postLogoutRedirectUri"] = movedP
		}
	}
}

func redirectsFor(redirect, post, public string, given bool, port int) (string, string) {
	if given && public != "" {
		return moveOrigin(redirect, public), moveOrigin(post, public)
	}
	if port > 0 {
		return onPort(redirect, port), onPort(post, port)
	}
	return redirect, post
}

func onPort(raw string, port int) string {
	parts, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	host := parts.Hostname()
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return raw
	}
	hostname := host
	if strings.Contains(host, ":") {
		hostname = "[" + host + "]"
	}
	user := ""
	if parts.User != nil {
		user = parts.User.String() + "@"
	}
	parts.Host = fmt.Sprintf("%s%s:%d", user, hostname, port)
	if parts.Path == "" {
		parts.Path = "/"
	}
	return parts.String()
}

func moveOrigin(value, public string) string {
	baseText := public
	if !strings.HasSuffix(baseText, "/") {
		baseText += "/"
	}
	base, err := url.Parse(baseText)
	if err != nil {
		return value
	}
	nxt, err := url.Parse(value)
	if err != nil {
		return value
	}
	host := base.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if base.Port() != "" {
		nxt.Host = host + ":" + base.Port()
	} else {
		nxt.Host = host
	}
	nxt.Scheme = base.Scheme
	if nxt.Path == "" {
		nxt.Path = "/"
	}
	return nxt.String()
}

func (a *app) route(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if recovered := recover(); recovered != nil {
			fmt.Fprintf(os.Stderr, "demo: %v\n", recovered)
			a.send(w, 500, page("Error", message("Something went wrong", "The demo could not answer this request. The details are in its log.", "Home")), "text/html; charset=utf-8", nil)
		}
	}()
	path := r.URL.Path
	if path == "/healthz" {
		a.send(w, 200, "ok", "text/plain", nil)
		return
	}
	if path == "/live-status" && r.Method == http.MethodGet {
		a.liveStatus(w, r)
		return
	}
	if path == "/styles.css" && r.Method == http.MethodGet {
		raw, _ := assets.ReadFile("public/styles.css")
		a.send(w, 200, string(raw), "text/css; charset=utf-8", nil)
		return
	}
	if path == "/app.js" && r.Method == http.MethodGet {
		raw, _ := assets.ReadFile("public/app.js")
		a.send(w, 200, string(raw), "text/javascript; charset=utf-8", nil)
		return
	}
	if path == "/" && r.Method == http.MethodGet {
		a.home(w, r)
		return
	}
	if path == "/login" && r.Method == http.MethodGet {
		a.login(w, r)
		return
	}
	if path == "/callback" && r.Method == http.MethodGet {
		a.callback(w, r)
		return
	}
	if path == "/logout" && r.Method == http.MethodPost {
		a.logout(w, r)
		return
	}
	if path == "/signals/verify" && r.Method == http.MethodPost {
		a.verify(w, r)
		return
	}
	if path == "/attribute-protected" {
		a.decide(w, r, "read", "attribute-protected", "attr1", false, "")
		return
	}
	if strings.HasPrefix(path, "/orders/") {
		orderID := path[len("/orders/"):]
		if orderID != "" && !strings.Contains(orderID, "/") {
			action := "write"
			if r.Method == http.MethodGet {
				action = "read"
			}
			a.decide(w, r, action, "order", orderID, true, orderID)
			return
		}
	}
	a.send(w, 404, page("Not found", "<h1>Not found</h1>"), "text/html; charset=utf-8", nil)
}

func (a *app) home(w http.ResponseWriter, r *http.Request) {
	sid, sess := a.sessionOf(r)
	var problem string
	rp, err := a.relyingParty()
	if err != nil {
		problem = "The relying party is not configured yet: " + err.Error() + ". Run scripts/configure_iya_sts.py."
	}
	tokenLine := ""
	if sess != nil && rp != nil {
		// The library's session cache answers a valid access token, refreshing
		// it (with a DPoP proof when DPoP is in use) when it has 30 seconds or
		// less left. A refused refresh removes the cache entry, and the demo
		// ends the local session with it.
		access, err := rp.SessionAccessToken(sid)
		if err != nil {
			a.endSession(sid)
			sess = nil
			problem = "The session ended: " + err.Error()
		} else {
			tokenLine = "The access token is a " + access.TokenType + " token"
			if access.HasExpires {
				tokenLine += fmt.Sprintf(", good for %d more seconds", int(access.ExpiresAt-float64(time.Now().Unix())))
			}
			tokenLine += "."
		}
	}
	if sess != nil && sess.Login != nil {
		login := sess.Login
		info := map[string]any{}
		if rp != nil {
			info = a.userinfo(rp, sid, sess)
		}
		who := displayName(login, info)
		rows := ""
		for _, row := range [][2]string{
			{"Subject", login.Subject},
			{"Issuer", login.Issuer},
			{"Email", firstText(login.Email, info["email"])},
			{"Name", firstText(login.Name, info["name"])},
			{"Username", who},
			{"acr", acrOf(login, info)},
		} {
			if row[1] == "" {
				continue
			}
			rows += "<tr><th>" + html.EscapeString(row[0]) + "</th><td>" + html.EscapeString(row[1]) + "</td></tr>"
		}
		identity := "<table class=\"facts\">" + rows + "</table><p><small>" + html.EscapeString(tokenLine) + " The access token and the refresh token stay in this process. This page does not show them.</small></p><form method=\"post\" action=\"/logout\"><button type=\"submit\">Sign out</button></form>"
		tab := r.URL.Query().Get("tab")
		if tab != "events" && tab != "pep" {
			tab = "identity"
		}
		content := identity
		if tab == "events" {
			content = a.eventsPanel(r.URL.Query().Get("verify"))
		} else if tab == "pep" {
			content = policyPanel(pepStatusOf(rp))
		}
		body := "<h1>Signed in as " + html.EscapeString(who) + "</h1>" + sectionTabs(tab) + "<div role=\"tabpanel\" id=\"panel\">" + content + "</div>"
		a.send(w, 200, pageAccount("Signed in", body, who), "text/html; charset=utf-8", nil)
		return
	}
	issuer := ""
	if rp != nil {
		if text := sprint(rp.Metadata()["issuer"]); text != "" {
			issuer = " of " + html.EscapeString(text)
		}
	}
	problemHTML := ""
	if problem != "" {
		problemHTML = "<p class=\"problem\">" + html.EscapeString(problem) + "</p>"
	}
	body := "<h1>Sign in with OpenID Connect</h1>" + problemHTML + "<p>This application is a confidential client" + issuer + ". It sends the browser to the authorization endpoint (Authorization Code, PKCE S256) and takes the tokens on the back channel.</p><p class=\"buttons\"><a class=\"button primary\" href=\"/login\">Sign in with OpenID Connect</a></p>"
	a.send(w, 200, page("Sign in", body), "text/html; charset=utf-8", nil)
}

// liveStatus reports the sign-in and the Shared Signals events this process
// has accepted, for scripts/live_iya_sts.py. It never includes a token.
func (a *app) liveStatus(w http.ResponseWriter, r *http.Request) {
	sid, sess := a.sessionOf(r)
	a.mu.Lock()
	rp := a.rp
	events := append([]liveEvent{}, a.events...)
	state := a.receiverState
	a.mu.Unlock()
	var info map[string]any
	if sess != nil && rp != nil {
		info = a.userinfo(rp, sid, sess)
	} else if sess != nil {
		info = a.heldUserinfo(sid, sess)
	}
	var subject, username, sub, acr any
	if sess != nil && sess.Login != nil {
		if who := displayName(sess.Login, info); who != "" {
			subject = who
			username = who
		}
		if sess.Login.Subject != "" {
			sub = sess.Login.Subject
		}
		if text := acrOf(sess.Login, info); text != "" {
			acr = text
		}
	}
	pepStatus := pepStatusOf(rp)
	raw, _ := json.Marshal(map[string]any{
		"signedIn": sess != nil,
		"subject":  subject,
		"username": username,
		"sub":      sub,
		"acr":      acr,
		"pep":      pepStatus,
		"receiver": state,
		"events":   events,
	})
	a.send(w, 200, string(raw), "application/json", nil)
}

// rememberLiveEvent records an accepted event for /live-status. Every
// signed-in user sees every event. The receiver ends a session when the
// event names one it tracks; a session-revoked that matched none ends the
// local sessions whose person (sub) or email is the event's subject, and
// no one else's.
func (a *app) rememberLiveEvent(event oidc.SignalEvent) {
	var jti *string
	if event.JTI != "" {
		value := event.JTI
		jti = &value
	}
	a.mu.Lock()
	a.events = append(a.events, liveEvent{Type: event.Type, JTI: jti})
	if event.Type != oidc.Event["sessionRevoked"] || len(event.Sessions) != 0 {
		a.mu.Unlock()
		return
	}
	var ended []string
	for sid, sess := range a.sessions {
		if sessionIsSubject(sess, event.Subject) {
			delete(a.sessions, sid)
			ended = append(ended, sid)
		}
	}
	receiver := a.receiver
	rp := a.rp
	a.mu.Unlock()
	// Outside the lock: RemoveSession waits for a refresh in flight.
	for _, sid := range ended {
		if receiver != nil {
			receiver.Untrack(sid)
		}
		if rp != nil {
			_ = rp.RemoveSession(sid)
		}
	}
}

// sessionIsSubject reports whether an event's subject names the person
// signed in to sess: their sub, or their email address.
func sessionIsSubject(sess *session, subject map[string]string) bool {
	if sess == nil || sess.Login == nil {
		return false
	}
	if person := subject["person"]; person != "" && person == sess.Login.Subject {
		return true
	}
	email := strings.ToLower(strings.TrimSpace(subject["email"]))
	if email == "" {
		return false
	}
	// An address is matched only when it was verified.
	if verified, _ := sess.Login.Claims["email_verified"].(bool); verified && strings.ToLower(sess.Login.Email) == email {
		return true
	}
	if verified, _ := sess.Userinfo["email_verified"].(bool); !verified {
		return false
	}
	if held, ok := sess.Userinfo["email"].(string); ok && strings.ToLower(held) == email {
		return true
	}
	return false
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	rp, err := a.relyingParty()
	if err != nil {
		a.send(w, 500, page("Error", message("Something went wrong", err.Error(), "")), "text/html; charset=utf-8", nil)
		return
	}
	request, err := rp.AuthorizeOptions(oidc.AuthorizeOptions{Prompt: r.URL.Query().Get("prompt")})
	if err != nil {
		a.send(w, 500, page("Error", message("Something went wrong", err.Error(), "")), "text/html; charset=utf-8", nil)
		return
	}
	txn := map[string]string{"state": request.State, "nonce": request.Nonce, "code_verifier": request.CodeVerifier, "redirect_uri": request.RedirectURI, "acr_values": request.ACRValues}
	a.redirect(w, http.StatusFound, request.URL, []string{a.cookie(cookieTxn, a.seal(txn), "/callback", 600)})
}

func (a *app) callback(w http.ResponseWriter, r *http.Request) {
	rp, err := a.relyingParty()
	clear := a.cookie(cookieTxn, "", "/callback", 0)
	if err != nil {
		a.send(w, 500, page("Error", message("Something went wrong", err.Error(), "")), "text/html; charset=utf-8", []string{clear})
		return
	}
	query := map[string]string{}
	for key, values := range r.URL.Query() {
		if len(values) > 0 {
			query[key] = values[0]
		}
	}
	txn := a.unseal(cookieValue(r, cookieTxn))
	if txn == nil {
		a.send(w, 400, page("Sign-in failed", message("Sign-in failed", "validation: this callback is not a sign-in this browser started", "Start again")), "text/html; charset=utf-8", []string{clear})
		return
	}
	request := &oidc.Transaction{State: txn["state"], Nonce: txn["nonce"], CodeVerifier: txn["code_verifier"], RedirectURI: txn["redirect_uri"], ACRValues: txn["acr_values"]}
	sid := randomToken()
	// The library keeps the sign-in's tokens in its session cache under sid.
	login, err := rp.CompleteSession(query, request, sid)
	if err != nil {
		what := err.Error()
		if oe, ok := err.(*oidc.OidcError); ok {
			what = oe.Code + ": " + oe.Error()
		}
		a.send(w, 400, page("Sign-in failed", message("Sign-in failed", what, "Start again")), "text/html; charset=utf-8", []string{clear})
		return
	}
	a.mu.Lock()
	held := &session{Login: login, Expires: float64(time.Now().Unix()) + 8*3600}
	a.sessions[sid] = held
	receiver := a.receiver
	a.mu.Unlock()
	_ = a.userinfo(rp, sid, held)
	if receiver != nil {
		receiver.Track(oidc.TrackedFromLogin(sid, login, nil))
	}
	a.redirect(w, 303, "/", []string{clear, a.cookie(cookieSession, sid, "/", 8*3600)})
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	sid, _ := a.sessionOf(r)
	a.endSession(sid)
	a.redirect(w, 303, "/", []string{a.cookie(cookieSession, "", "/", 0)})
}

// endSession ends a local session: the demo's record, the receiver's index
// and the library's session cache.
func (a *app) endSession(sid string) {
	if sid == "" {
		return
	}
	a.mu.Lock()
	delete(a.sessions, sid)
	receiver := a.receiver
	rp := a.rp
	a.mu.Unlock()
	if receiver != nil {
		receiver.Untrack(sid)
	}
	if rp != nil {
		_ = rp.RemoveSession(sid)
	}
}

func (a *app) relyingParty() (*oidc.RelyingParty, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.loaded {
		return a.rp, a.rpErr
	}
	a.loaded = true
	rp, err := a.load()
	a.rp = rp
	a.rpErr = err
	if err != nil {
		return nil, err
	}
	a.startReceiver(rp)
	return rp, nil
}

func (a *app) load() (*oidc.RelyingParty, error) {
	raw, err := os.ReadFile(a.configPath)
	if err != nil {
		return nil, err
	}
	doc := map[string]any{}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if file := os.Getenv("OIDC_METADATA_FILE"); file != "" {
		doc["metadataFile"] = file
		delete(doc, "metadataUrl")
		delete(doc, "issuer")
	}
	port := envPort()
	applyRedirects(doc, port, a.publicURL, a.publicGiven)
	if doc["signals"] == false {
		a.receiverState = "not configured (signals are off)"
	} else if ssf, ok := doc["ssf"].(map[string]any); !ok || sprint(ssf["transmitter"]) == "" {
		a.receiverState = "not configured (no ssf block in the configuration file)"
	} else {
		a.receiverState = "starting"
	}
	base := configDir(a.configPath)
	resolved, err := oidc.ResolveConfig(doc, base)
	if err != nil {
		return nil, err
	}
	return oidc.Create(resolved)
}

func (a *app) startReceiver(rp *oidc.RelyingParty) {
	cfg := rp.Config()
	if cfg["signals"] == false || cfg["ssf"] == nil || a.receiver != nil {
		if cfg["signals"] == false {
			a.receiverState = "not configured (signals are off)"
		}
		return
	}
	ssf, _ := cfg["ssf"].(map[string]any)
	if ssf == nil || sprint(ssf["transmitter"]) == "" {
		return
	}
	interval := number(ssf["pollIntervalMs"])
	if interval == 0 {
		interval = 5000
	}
	// Client: every transmitter call carries rp's client-credentials token,
	// with a DPoP proof when that token is DPoP-bound, and an ended session's
	// entry leaves the library's session cache.
	receiver, err := oidc.NewSignalsReceiver(sprint(ssf["transmitter"]), func(ids []string, _ oidc.SignalEvent) {
		a.mu.Lock()
		for _, id := range ids {
			delete(a.sessions, id)
		}
		a.mu.Unlock()
	}, oidc.ReceiverOptions{
		TLS:            rp.TLS(),
		Client:         rp,
		Scope:          "ssf.manage",
		Description:    "oidc-caep-risc-go demo (" + sprint(cfg["clientId"]) + ")",
		PollIntervalMs: interval,
	})
	if err != nil {
		a.receiverState = "not running: " + err.Error()
		fmt.Fprintf(os.Stderr, "ssf: the receiver did not start: %v\n", err)
		return
	}
	receiver.On("*", a.rememberLiveEvent)
	a.receiver = receiver
	if err := receiver.Start(); err != nil {
		a.receiver = nil
		a.receiverState = "not running: " + err.Error()
		fmt.Fprintf(os.Stderr, "ssf: the receiver did not start: %v\n", err)
		return
	}
	a.receiverState = fmt.Sprintf("polling stream %s at %s", sprint(receiver.Stream()["stream_id"]), sprint(ssf["transmitter"]))
}

func (a *app) state() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.receiverState
}

func (a *app) sessionOf(r *http.Request) (string, *session) {
	sid := cookieValue(r, cookieSession)
	a.mu.Lock()
	defer a.mu.Unlock()
	sess := a.sessions[sid]
	if sess == nil {
		return "", nil
	}
	if sess.Expires <= float64(time.Now().Unix()) {
		delete(a.sessions, sid)
		if a.rp != nil {
			// Not under a.mu: RemoveSession waits for a refresh in flight.
			go func(rp *oidc.RelyingParty) { _ = rp.RemoveSession(sid) }(a.rp)
		}
		return "", nil
	}
	return sid, sess
}

func (a *app) cookie(name, value, path string, maxAge int) string {
	parts := []string{name + "=" + value, "Path=" + path, "HttpOnly", "SameSite=Lax"}
	if a.secureCookies {
		parts = append(parts, "Secure")
	}
	if maxAge >= 0 {
		parts = append(parts, fmt.Sprintf("Max-Age=%d", maxAge))
	}
	return strings.Join(parts, "; ")
}

func (a *app) send(w http.ResponseWriter, status int, body, contentType string, cookies []string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	for _, cookie := range cookies {
		w.Header().Add("Set-Cookie", cookie)
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (a *app) redirect(w http.ResponseWriter, status int, location string, cookies []string) {
	w.Header().Set("Location", location)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Length", "0")
	for _, cookie := range cookies {
		w.Header().Add("Set-Cookie", cookie)
	}
	w.WriteHeader(status)
}

// messageTemplate draws the demo's message pages. html/template escapes each
// value for the context it lands in, so an error text that carries quotes or
// markup (an authorization server's error_description, a JSON fragment) stays
// text.
var messageTemplate = template.Must(template.New("message").Parse(
	`<h1>{{.Heading}}</h1><p class="problem">{{.Problem}}</p>{{if .Link}}<p><a href="/">{{.Link}}</a></p>{{end}}`))

func message(heading, problem, link string) string {
	var out strings.Builder
	if err := messageTemplate.Execute(&out, struct{ Heading, Problem, Link string }{heading, problem, link}); err != nil {
		fmt.Fprintf(os.Stderr, "demo: message page: %v\n", err)
		return "<h1>Something went wrong</h1>"
	}
	return out.String()
}

func sectionTabs(active string) string {
	return `<nav class="page-tabs" role="tablist" aria-label="Sections">` +
		tabLink("identity", "Identity", active) +
		tabLink("events", "CAEP &amp; RISC events", active) +
		tabLink("pep", "Policy enforcement", active) +
		`</nav>`
}

func tabLink(id, label, active string) string {
	selected := "false"
	current := ""
	if id == active {
		selected = "true"
		current = ` aria-current="page"`
	}
	return `<a class="page-tab" role="tab" href="/?tab=` + id + `" aria-selected="` + selected + `"` + current + `>` + label + `</a>`
}

// eventsPanel is the CAEP and RISC tab: the stream, the verification
// request, and the events this process has accepted. A verification row is
// the signal the transmitter sent back, not the acknowledgement of the ask.
func (a *app) eventsPanel(verify string) string {
	a.mu.Lock()
	events := append([]liveEvent{}, a.events...)
	a.mu.Unlock()
	notice := ""
	switch verify {
	case "sent":
		notice = `<p class="notice">A verification event was requested; it appears below when the transmitter sends it.</p>`
	case "refused":
		notice = `<p class="problem">The transmitter refused the verification request.</p>`
	}
	items := ""
	for i := len(events) - 1; i >= 0; i-- {
		event := events[i]
		class := ""
		if strings.Contains(strings.ToLower(event.Type), "verification") {
			class = ` class="log-item"`
		}
		items += "<li" + class + "><p>" + html.EscapeString(event.Type) + "</p></li>"
	}
	if items == "" {
		items = `<li class="empty">No CAEP or RISC event yet.</li>`
	}
	return notice + "<p><small>Shared Signals: " + html.EscapeString(a.state()) + "</small></p>" +
		`<form id="verify-form" method="post" action="/signals/verify"><button type="submit">Ask for a verification event</button></form>` +
		`<ul class="log" id="log">` + items + `</ul>`
}

// verify asks the transmitter for a verification event and waits briefly for
// the receiver to accept it, so the events tab that answers the redirect
// already shows the row.
func (a *app) verify(w http.ResponseWriter, r *http.Request) {
	if _, sess := a.sessionOf(r); sess == nil {
		a.redirect(w, http.StatusSeeOther, "/", nil)
		return
	}
	a.mu.Lock()
	before := verificationCount(a.events)
	receiver := a.receiver
	a.mu.Unlock()
	outcome := "refused"
	if receiver != nil {
		if err := receiver.Verify(fmt.Sprintf("demo-%d", time.Now().UnixNano())); err != nil {
			fmt.Fprintf(os.Stderr, "ssf: verification request refused: %v\n", err)
		} else {
			outcome = "sent"
		}
	}
	if outcome == "sent" {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			a.mu.Lock()
			got := verificationCount(a.events)
			a.mu.Unlock()
			if got > before {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	a.redirect(w, http.StatusSeeOther, "/?tab=events&verify="+outcome, nil)
}

func verificationCount(events []liveEvent) int {
	count := 0
	for _, event := range events {
		if strings.Contains(strings.ToLower(event.Type), "verification") {
			count++
		}
	}
	return count
}

// policyPanel is the Policy enforcement tab. status is pep.Status (its JSON
// names are the field names). Nil means no PEP is configured.
func policyPanel(status any) string {
	return policyFragment(status)
}

func policyFragment(status any) string {
	if status == nil {
		return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>"
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return "<h2>Policy enforcement</h2><p>The policy enforcement point did not report its status.</p>"
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return "<h2>Policy enforcement</h2><p>The policy enforcement point did not report its status.</p>"
	}
	local := false
	if mode, ok := doc["Mode"].(string); ok && mode == "local" {
		local = true
	}
	decisions := pepRow("Decisions", pepText(doc["Decisions"])) +
		pepRow("Allowed", pepText(doc["Allowed"])) +
		pepRow("Denied", pepText(doc["Refused"])) +
		pepRow("Unavailable (no decision; refused)", pepText(doc["Unavailable"])) +
		pepRow("Stopped by an obligation", pepText(doc["Undischargeable"])) +
		pepRow("Mean time per decision", pepMicros(doc["MeanDecisionMicros"])) +
		pepRow("Slowest decision", pepMicros(doc["MaxDecisionMicros"]))
	if !local {
		decisions += pepRow("Permit cache", pepText(doc["PermitCacheEntries"])+" held, "+pepText(doc["PermitCacheHits"])+" answered from it")
	}
	held := "— (central mode: iya-sts decides)"
	if local {
		held = pepText(doc["PolicyCount"])
	}
	policy := pepRow("Policies held", held) +
		pepRow("Last policy update", pepWhen(doc["SincePolicyUpdate"], true)) +
		pepRow("Last pull (changed or not)", pepWhen(doc["SinceLastPull"], true)) +
		pepRow("Next scheduled pull", pepWhen(doc["UntilNextPull"], false)) +
		pepRow("Pulls", pepText(doc["Pulls"])+" ("+pepText(doc["PullsChanged"])+" brought changes, "+pepText(doc["PullFailures"])+" failed)") +
		pepRow("Policy-change events", pepText(doc["EventsReceived"])+" acted on, "+pepText(doc["EventsIgnored"])+" for another PEP; last "+pepWhen(doc["SinceLastEvent"], true)) +
		pepRow("Catalogue claims sent", pepText(doc["CatalogueSubjectProperties"]))
	if local {
		policy += pepRow("Policy set version", pepText(doc["SyncToken"]))
	}
	policy += pepRow("Catalogue version", pepText(doc["CatalogueToken"]))
	up := strings.TrimPrefix(pepWhen(doc["Uptime"], false), "in ")
	thePEP := pepRow("Name", pepText(doc["Name"])) +
		pepRow("Mode", pepText(doc["Mode"])) +
		pepRow("Application", pepText(doc["Application"])) +
		pepRow("iya-sts", pepText(doc["PDPURL"])) +
		pepRow("Registered", pepText(doc["Registered"])) +
		pepRow("Running", pepText(doc["Running"])+" (up "+up+")") +
		pepRow("Policy-change events on the stream", pepText(doc["EventStream"])) +
		pepRow("Protocol version", pepText(doc["ProtocolVersion"])) +
		pepRow("Key thumbprint", pepText(doc["KeyThumbprint"]))
	control := pepRow("Heartbeats", pepText(doc["Heartbeats"])+" ("+pepText(doc["HeartbeatFailures"])+" failed)") +
		pepRow("Last heartbeat", pepWhen(doc["SinceLastHeartbeat"], true)) +
		pepRow("Next heartbeat", pepWhen(doc["UntilNextHeartbeat"], false)) +
		pepRow("Registrations", pepText(doc["Registrations"])) +
		pepRow("Decision records", pepText(doc["RecordsQueued"])+" queued, "+pepText(doc["RecordsShipped"])+" sent, "+pepText(doc["RecordsDropped"])+" dropped")
	out := "<h2>Policy enforcement</h2>"
	if text, ok := doc["LastError"].(string); ok && text != "" {
		out += `<details class="card pane" id="pep-problems" open><summary><h2>Problems</h2></summary><p class="problem">` + html.EscapeString(text) + `</p></details>`
	}
	out += pepPane("pep-decisions", "Decisions", decisions)
	out += pepPane("pep-cached-policy", "Cached policy", policy)
	out += pepPane("pep-the-pep", "The PEP", thePEP)
	out += pepPane("pep-control-plane", "Control plane", control)
	return out
}

func pepPane(id, title, rows string) string {
	return `<details class="card pane" id="` + id + `" open><summary><h2>` + html.EscapeString(title) + `</h2></summary><table class="facts">` + rows + `</table></details>`
}

func pepRow(label, value string) string {
	return "<tr><th>" + html.EscapeString(label) + "</th><td>" + html.EscapeString(value) + "</td></tr>"
}

func pepText(value any) string {
	switch v := value.(type) {
	case nil:
		return "—"
	case string:
		if v == "" {
			return "—"
		}
		return v
	case bool:
		if v {
			return "yes"
		}
		return "no"
	case float64:
		if v == float64(int64(v)) {
			return fmt.Sprintf("%d", int64(v))
		}
		return fmt.Sprint(v)
	case int:
		return fmt.Sprintf("%d", v)
	case int64:
		return fmt.Sprintf("%d", v)
	case json.Number:
		return v.String()
	default:
		return fmt.Sprint(v)
	}
}

func pepNumber(value any) (int64, bool) {
	switch n := value.(type) {
	case float64:
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return i, true
	default:
		return 0, false
	}
}

func pepWhen(value any, ago bool) string {
	n, ok := pepNumber(value)
	if !ok {
		return "—"
	}
	seconds := n / 1000
	if seconds == 0 {
		if ago {
			return "just now"
		}
		return "now"
	}
	var text string
	if seconds < 120 {
		text = fmt.Sprintf("%d s", seconds)
	} else if seconds < 7200 {
		text = fmt.Sprintf("%d min %d s", seconds/60, seconds%60)
	} else {
		text = fmt.Sprintf("%d h %d min", seconds/3600, (seconds%3600)/60)
	}
	if ago {
		return text + " ago"
	}
	return "in " + text
}

func pepMicros(value any) string {
	n, ok := pepNumber(value)
	if !ok {
		return "—"
	}
	if n >= 1000 {
		return fmt.Sprintf("%.1f ms", float64(n)/1000)
	}
	return fmt.Sprintf("%d µs", n)
}

func page(title, body string) string {
	return pageAccount(title, body, "")
}

func pageAccount(title, body, account string) string {
	menu := ""
	if account != "" {
		menu = `<details class="acct-menu"><summary>` + html.EscapeString(account) + `</summary><div role="menu"><a role="menuitem" href="/login?prompt=login">Sign in with another account</a><form method="post" action="/logout"><button type="submit">Sign out</button></form></div></details>`
	}
	nav := `<nav class="site-nav"><a href="/attribute-protected">Attribute-protected</a> <a href="/orders/42">Order 42</a></nav>`
	return "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>" + html.EscapeString(title) + "</title><link rel=\"stylesheet\" href=\"/styles.css\"></head>\n<body><header><a href=\"/\">oidc-caep-risc demo</a>" + nav + menu + "</header><main>\n" + body + "\n</main><footer>A traditional web application signing in with OpenID Connect through oidc-caep-risc.</footer></body>\n</html>\n"
}

func (a *app) seal(value map[string]string) string {
	raw, _ := json.Marshal(value)
	body := base64.RawURLEncoding.EncodeToString(raw)
	return body + "." + a.mac(body)
}

func (a *app) unseal(token string) map[string]string {
	if token == "" || !strings.Contains(token, ".") {
		return nil
	}
	body, tag, _ := strings.Cut(token, ".")
	if !hmac.Equal([]byte(a.mac(body)), []byte(tag)) {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

func (a *app) mac(value string) string {
	sum := hmac.New(sha256.New, a.secret)
	_, _ = sum.Write([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum.Sum(nil))
}

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

func randomToken() string {
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func configDir(path string) string {
	i := strings.LastIndex(path, "/")
	if i < 0 {
		return "."
	}
	return path[:i]
}

func sprint(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func (a *app) stopBackground() {
	a.mu.Lock()
	receiver := a.receiver
	rp := a.rp
	a.receiver = nil
	a.mu.Unlock()
	if receiver != nil {
		receiver.Stop()
	}
	if rp != nil {
		rp.Close()
	}
}

func (a *app) readyParty() *oidc.RelyingParty {
	a.mu.Lock()
	loaded := a.loaded
	rp := a.rp
	a.mu.Unlock()
	if loaded {
		return rp
	}
	party, _ := a.relyingParty()
	return party
}

func (a *app) decide(w http.ResponseWriter, r *http.Request, action, resourceType, resourceID string, order bool, orderID string) {
	sid, sess := a.sessionOf(r)
	if sess == nil || sess.Login == nil {
		a.send(w, http.StatusUnauthorized, page("Sign in first", "<h1>Sign in first</h1><p><a href=\"/login\">Sign in</a></p>"), "text/html; charset=utf-8", nil)
		return
	}
	rp := a.readyParty()
	if !hasPep(rp) {
		a.send(w, http.StatusForbidden, page("Not allowed", "<h1>Not allowed</h1><p>No decision could be asked for.</p>"), "text/html; charset=utf-8", nil)
		return
	}
	info := a.userinfo(rp, sid, sess)
	permit, status := pepDecide(rp, sess.Login, info, action, resourceType, resourceID)
	who := displayName(sess.Login, info)
	if permit {
		if order {
			body := "<h1>Order " + html.EscapeString(orderID) + "</h1><p>The PEP permitted <code>" + html.EscapeString(action) + "</code>.</p>"
			a.send(w, status, pageAccount("Order "+orderID, body, who), "text/html; charset=utf-8", nil)
			return
		}
		body := "<h1>Allowed</h1><p>The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.</p>"
		a.send(w, status, pageAccount("Allowed", body, who), "text/html; charset=utf-8", nil)
		return
	}
	a.send(w, status, pageAccount("Not allowed", "<h1>Not allowed</h1>", who), "text/html; charset=utf-8", nil)
}

// userinfo asks UserInfo when the relying party is already loaded. A failure
// keeps the last result and never fails the sign-in.
func (a *app) userinfo(rp *oidc.RelyingParty, sid string, sess *session) map[string]any {
	if sess == nil {
		return nil
	}
	if rp == nil || sess.Login == nil || sess.Login.Subject == "" || sid == "" {
		return a.heldUserinfo(sid, sess)
	}
	access, err := rp.SessionAccessToken(sid)
	if err != nil {
		return a.heldUserinfo(sid, sess)
	}
	info, err := rp.UserInfo(access.AccessToken, sess.Login.Subject)
	if err != nil || info == nil {
		return a.heldUserinfo(sid, sess)
	}
	a.mu.Lock()
	if current := a.sessions[sid]; current != nil {
		current.Userinfo = info
	} else {
		sess.Userinfo = info
	}
	a.mu.Unlock()
	return info
}

// heldUserinfo is the last UserInfo answer kept for a session, read under
// a.mu because another request for the same session may be writing it.
func (a *app) heldUserinfo(sid string, sess *session) map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	if current := a.sessions[sid]; current != nil {
		return current.Userinfo
	}
	return sess.Userinfo
}

func displayName(login *oidc.Login, info map[string]any) string {
	if login == nil {
		return ""
	}
	claims := map[string]any{}
	for key, value := range login.Claims {
		claims[key] = value
	}
	for key, value := range info {
		claims[key] = value
	}
	for _, key := range []string{"username", "preferred_username"} {
		if text, ok := claims[key].(string); ok && text != "" {
			return text
		}
	}
	if login.PreferredUsername != "" {
		return login.PreferredUsername
	}
	return login.Subject
}

func acrOf(login *oidc.Login, info map[string]any) string {
	if login == nil {
		return ""
	}
	claims := map[string]any{}
	for key, value := range login.Claims {
		claims[key] = value
	}
	for key, value := range info {
		claims[key] = value
	}
	switch value := claims["acr"].(type) {
	case string:
		return value
	case []any:
		parts := make([]string, 0, len(value))
		for _, item := range value {
			text := sprint(item)
			if strings.TrimSpace(text) != "" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}

func firstText(have string, extra any) string {
	if have != "" {
		return have
	}
	text, _ := extra.(string)
	return text
}

func number(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	default:
		return 0
	}
}

// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

const pollMethod = "urn:ietf:rfc:8936"

// Logger receives receiver progress. The default writes a line.
type Logger interface {
	Info(message string)
	Warn(message string)
	Error(message string)
}

type stdLogger struct{}

func (stdLogger) Info(message string)  { fmt.Println(message) }
func (stdLogger) Warn(message string)  { fmt.Println(message) }
func (stdLogger) Error(message string) { fmt.Println(message) }

// SignalEvent is one event from a Security Event Token.
type SignalEvent struct {
	Type     string
	Payload  map[string]any
	Subject  map[string]string
	JTI      string
	Sessions []string
	Ended    bool
	IAT      *float64
	Txn      string
}

// ReceiverOptions are the optional parts of a SignalsReceiver.
// Client makes every call to the transmitter with Client's client-credentials
// token for Scope (default ssf.manage), with a DPoP proof when that token is
// DPoP-bound, and clears the session cache entry of every session an event
// ends. Headers, when Client is nil, supplies the headers instead.
type ReceiverOptions struct {
	TLS             map[string]string
	Client          *RelyingParty
	Scope           string
	Headers         func() map[string]string
	EventsRequested []string
	EndOn           []string
	Index           *SessionIndex
	// Cache is the relying party whose session cache the events in
	// CacheRevocationEvents clear, through its store, so every process
	// sharing that store loses the sessions. It defaults to Client; with
	// neither, events clear no cache.
	Cache          *RelyingParty
	Description    string
	PollIntervalMs int
	MaxEvents      int
	Log            Logger
}

type flight struct {
	done     chan struct{}
	result   bool
	err      error
	finished bool
}

// SignalsReceiver finds or creates this application's poll stream and turns events into local sessions.
type SignalsReceiver struct {
	transmitter     string
	onEnd           func([]string, SignalEvent)
	tls             map[string]string
	client          *RelyingParty
	scope           string
	headers         func() map[string]string
	eventsRequested []string
	endOn           []string
	description     string
	pollMS          int
	maxEvents       int
	log             Logger
	index           *SessionIndex
	cache           *RelyingParty
	subjectsOn      bool

	added     map[string]bool
	addedMu   sync.Mutex
	pepStream *string

	mu      sync.Mutex
	config  map[string]any
	stream  map[string]any
	keys    []map[string]any
	keysAt  float64
	running bool
	ack     []string
	errs    map[string]map[string]string
	// retrying holds, by jti, the cache removals of a SET that failed and
	// is left unacknowledged for the transmitter to deliver again;
	// localRetries the removals of SETs given up on, re-applied each poll.
	retrying map[string]*cacheRetry
	// removeLocalHook, when set by a test, replaces the removal of a local
	// session from the cache.
	removeLocalHook func(localID string, notAfter float64) error
	retryOrder      []string
	pastBound       map[string]struct{}
	pastOrder       []string
	localRetries    []cacheRevocation
	budgetLogged    bool
	handlers        map[string][]func(SignalEvent)
	inflight        *flight
	stop            chan struct{}
	done            chan struct{}
}

func NewSignalsReceiver(transmitter string, onEnd func([]string, SignalEvent), opts ReceiverOptions) (*SignalsReceiver, error) {
	if onEnd == nil {
		return nil, errCode("config", "onEndSessions is required")
	}
	if transmitter == "" || !regexp.MustCompile(`^https?://`).MatchString(transmitter) {
		return nil, errCode("config", "transmitter must be an http(s) URL")
	}
	events := opts.EventsRequested
	if len(events) == 0 {
		events = append([]string(nil), DefaultEventsRequested...)
	} else {
		events = append([]string(nil), events...)
	}
	if wantsEvents(opts.Client) && !containsString(events, policiesChangedEvent) {
		events = append(events, policiesChangedEvent)
	}
	endOn := opts.EndOn
	if len(endOn) == 0 {
		endOn = append([]string(nil), DefaultEndingEvents...)
	} else {
		endOn = append([]string(nil), endOn...)
	}
	poll := opts.PollIntervalMs
	if poll <= 0 {
		poll = 5000
	}
	maxEvents := opts.MaxEvents
	if maxEvents <= 0 {
		maxEvents = 50
	}
	log := opts.Log
	if log == nil {
		log = stdLogger{}
	}
	scope := opts.Scope
	if scope == "" {
		scope = "ssf.manage"
	}
	index := opts.Index
	if index == nil {
		index = NewSessionIndex(0)
	}
	cache := opts.Cache
	if cache == nil {
		cache = opts.Client
	}
	receiver := &SignalsReceiver{
		transmitter:     strings.TrimRight(transmitter, "/"),
		onEnd:           onEnd,
		tls:             opts.TLS,
		client:          opts.Client,
		scope:           scope,
		headers:         opts.Headers,
		eventsRequested: events,
		endOn:           endOn,
		description:     opts.Description,
		pollMS:          poll,
		maxEvents:       maxEvents,
		log:             log,
		index:           index,
		cache:           cache,
		subjectsOn:      subjectsOn(opts.Client),
		added:           map[string]bool{},
		errs:            map[string]map[string]string{},
		handlers:        map[string][]func(SignalEvent){},
	}
	if wantsEvents(opts.Client) {
		receiver.On(policiesChangedEvent, receiver.policyEvent)
	}
	return receiver, nil
}

// Stream is a copy of the stream the receiver is polling, once started.
func (r *SignalsReceiver) Stream() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stream == nil {
		return nil
	}
	copied := make(map[string]any, len(r.stream))
	for key, value := range r.stream {
		copied[key] = value
	}
	return copied
}

func (r *SignalsReceiver) Track(session map[string]any) {
	previous := r.index.Add(session)
	defer func() {
		if recovered := recover(); recovered != nil {
			r.log.Warn(fmt.Sprintf("ssf: Add Subject failed: %v", recovered))
		}
	}()
	if previous != nil {
		r.subjectGone(previous)
	}
	r.subjectAdded(session)
}

func (r *SignalsReceiver) Untrack(localID string) {
	gone := r.index.Remove(localID)
	if gone == nil {
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			r.log.Warn(fmt.Sprintf("ssf: Remove Subject failed: %v", recovered))
		}
	}()
	r.subjectGone(gone)
}

func (r *SignalsReceiver) On(eventType string, handler func(SignalEvent)) *SignalsReceiver {
	r.mu.Lock()
	r.handlers[eventType] = append(r.handlers[eventType], handler)
	r.mu.Unlock()
	return r
}

func (r *SignalsReceiver) call(method, rawURL string, body any) (int, any, string, error) {
	headers := map[string]string{"accept": "application/json"}
	if r.headers != nil {
		if extra := r.headers(); len(extra) > 0 {
			for k, v := range extra {
				headers[k] = v
			}
		}
	}
	var payload *string
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, "", errCause("ssf", err.Error(), err)
		}
		text := string(raw)
		payload = &text
		headers["content-type"] = "application/json"
	}
	var answer httpAnswer
	var err error
	if r.client != nil {
		access, ccErr := r.client.ClientCredentials(r.scope)
		if ccErr != nil {
			return 0, nil, "", ccErr
		}
		answer, err = r.client.resourceSend(method, rawURL, access.AccessToken, access.TokenType, headers, payload, r.tls, "ssf")
	} else {
		answer, err = send(rawURL, method, headers, payload, r.tls, "ssf")
	}
	if err != nil {
		return 0, nil, "", err
	}
	var parsed any
	if answer.Body != "" {
		decoded, decErr := decodeLoose([]byte(answer.Body))
		if decErr != nil {
			parsed = answer.Body
		} else {
			parsed = decoded
		}
	}
	return answer.Status, parsed, answer.Body, nil
}

func (r *SignalsReceiver) discover() (map[string]any, error) {
	urls := WellKnownURLs(r.transmitter, "ssf-configuration")
	last := fmtErr("ssf", "no transmitter configuration at %s", strings.Join(urls, " or "))
	for i, one := range urls {
		status, parsed, _, err := r.call("GET", one, nil)
		if err != nil {
			return nil, err
		}
		doc, _ := asMap(parsed)
		if status == 404 && i != len(urls)-1 {
			continue
		}
		if status != 200 || doc == nil || sprint(doc["configuration_endpoint"]) == "" || sprint(doc["jwks_uri"]) == "" {
			last = fmtErr("ssf", "%s answered %d without a usable transmitter configuration", one, status)
			continue
		}
		if methods, ok := asStringList(doc["delivery_methods_supported"]); ok && len(methods) > 0 && !containsString(methods, pollMethod) {
			return nil, errCode("ssf", "the transmitter does not offer poll delivery (RFC 8936)")
		}
		return doc, nil
	}
	return nil, last
}

func (r *SignalsReceiver) jwks(force bool) ([]map[string]any, error) {
	r.mu.Lock()
	if !force && len(r.keys) > 0 && nowSec()-r.keysAt < 3600 {
		keys := r.keys
		r.mu.Unlock()
		return keys, nil
	}
	uri := ""
	if r.config != nil {
		uri = sprint(r.config["jwks_uri"])
	}
	r.mu.Unlock()
	status, parsed, _, err := r.call("GET", uri, nil)
	if err != nil {
		return nil, err
	}
	doc, _ := asMap(parsed)
	list, _ := doc["keys"].([]any)
	if status != 200 || list == nil {
		return nil, fmtErr("ssf", "the transmitter's JWKS answered %d", status)
	}
	keys := make([]map[string]any, 0, len(list))
	for _, item := range list {
		key, ok := asMap(item)
		if !ok {
			return nil, fmtErr("ssf", "the transmitter's JWKS answered %d", status)
		}
		keys = append(keys, key)
	}
	r.mu.Lock()
	r.keys = keys
	r.keysAt = nowSec()
	r.mu.Unlock()
	return keys, nil
}

func (r *SignalsReceiver) ensureStream() (map[string]any, error) {
	r.mu.Lock()
	endpoint := sprint(r.config["configuration_endpoint"])
	r.mu.Unlock()
	status, parsed, _, err := r.call("GET", endpoint, nil)
	if err != nil {
		return nil, err
	}
	if status == 200 {
		var all []any
		switch t := parsed.(type) {
		case []any:
			all = t
		case nil:
		default:
			all = []any{t}
		}
		for _, item := range all {
			stream, ok := asMap(item)
			if !ok {
				continue
			}
			delivery, _ := asMap(stream["delivery"])
			if sprint(delivery["method"]) == pollMethod && sprint(stream["stream_id"]) != "" {
				return r.withRequestedEvents(stream, endpoint)
			}
		}
	} else if status != 404 {
		return nil, fmtErr("ssf", "listing the streams at %s answered %d: %s", endpoint, status, clip(jsonCompact(parsed), 300))
	}
	body := map[string]any{"delivery": map[string]any{"method": pollMethod}, "events_requested": r.eventsRequested}
	if r.description != "" {
		body["description"] = r.description
	}
	createdStatus, created, _, err := r.call("POST", endpoint, body)
	if err != nil {
		return nil, err
	}
	stream, _ := asMap(created)
	if (createdStatus != 200 && createdStatus != 201) || sprint(stream["stream_id"]) == "" {
		return nil, fmtErr("ssf", "creating a stream at %s answered %d: %s", endpoint, createdStatus, clip(jsonCompact(created), 300))
	}
	return stream, nil
}

// Start finds the transmitter and the stream, then polls until Stop.
func (r *SignalsReceiver) Start() error {
	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return nil
	}
	r.mu.Unlock()
	cfg, err := r.discover()
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.config = cfg
	r.mu.Unlock()
	if _, err := r.jwks(true); err != nil {
		return err
	}
	stream, err := r.ensureStream()
	if err != nil {
		return err
	}
	delivery, _ := asMap(stream["delivery"])
	if sprint(delivery["endpoint_url"]) == "" {
		return errCode("ssf", "the stream has no poll endpoint_url")
	}
	delivered, _ := stream["events_delivered"].([]any)
	r.log.Info(fmt.Sprintf("ssf: polling stream %s at %s, delivering %d event type(s)", sprint(stream["stream_id"]), sprint(delivery["endpoint_url"]), len(delivered)))
	r.mu.Lock()
	if r.running {
		r.stream = stream
		r.mu.Unlock()
		return nil
	}
	r.stream = stream
	r.running = true
	r.stop = make(chan struct{})
	r.done = make(chan struct{})
	done := r.done
	stop := r.stop
	r.mu.Unlock()
	r.rememberPepStream(stream)
	r.reportPep(r.pepStreamCopy())
	r.applicationAdded()
	for _, session := range r.index.Live() {
		r.subjectAdded(session)
	}
	go func() {
		defer close(done)
		r.loop(stop)
	}()
	return nil
}

// Stop stops polling. Acknowledgements not yet sent go out on the next Start's first poll.
// It waits until the poll loop has left, so a later PollOnce is not the poll Start already had in flight.
func (r *SignalsReceiver) Stop() {
	r.mu.Lock()
	r.running = false
	stop := r.stop
	done := r.done
	if stop != nil {
		select {
		case <-stop:
		default:
			close(stop)
		}
	}
	r.mu.Unlock()
	down := pepStreamDown
	r.reportPep(&down)
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(20 * time.Second):
	}
	r.mu.Lock()
	if r.done == done {
		r.done = nil
	}
	r.mu.Unlock()
}

func (r *SignalsReceiver) loop(stop <-chan struct{}) {
	for {
		r.mu.Lock()
		running := r.running
		interval := r.pollMS
		r.mu.Unlock()
		if !running {
			return
		}
		delay := time.Duration(interval) * time.Millisecond
		more, err := r.PollOnce()
		if err != nil {
			r.log.Warn("ssf: poll failed: " + err.Error())
			backoff := interval * 4
			if backoff > 60000 {
				backoff = 60000
			}
			delay = time.Duration(backoff) * time.Millisecond
		} else if more {
			delay = 0
		}
		r.mu.Lock()
		running = r.running
		r.mu.Unlock()
		if !running {
			return
		}
		timer := time.NewTimer(delay)
		select {
		case <-stop:
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// PollOnce is one poll. A call while a poll is in flight joins it.
func (r *SignalsReceiver) PollOnce() (bool, error) {
	r.mu.Lock()
	if r.inflight == nil || r.inflight.finished {
		f := &flight{done: make(chan struct{})}
		r.inflight = f
		go func() {
			result, err := r.pollNow()
			r.mu.Lock()
			f.result = result
			f.err = err
			f.finished = true
			close(f.done)
			r.mu.Unlock()
		}()
	}
	f := r.inflight
	r.mu.Unlock()
	<-f.done
	r.mu.Lock()
	result, err := f.result, f.err
	r.mu.Unlock()
	if err != nil {
		down := pepStreamDown
		r.reportPep(&down)
		return false, err
	}
	r.reportPep(r.pepStreamCopy())
	return result, nil
}

func (r *SignalsReceiver) pollNow() (bool, error) {
	r.reapplyLocalRetries()
	r.mu.Lock()
	stream := r.stream
	ack := append([]string(nil), r.ack...)
	r.ack = nil
	setErrs := r.errs
	r.errs = map[string]map[string]string{}
	r.mu.Unlock()
	delivery, _ := asMap(stream["delivery"])
	endpoint := sprint(delivery["endpoint_url"])
	body := map[string]any{"maxEvents": r.maxEvents, "returnImmediately": true}
	if len(ack) > 0 {
		body["ack"] = ack
	}
	if len(setErrs) > 0 {
		body["setErrs"] = setErrs
	}
	status, parsed, raw, err := r.call("POST", endpoint, body)
	if err != nil {
		r.restore(ack, setErrs)
		return false, err
	}
	if status != 200 {
		r.restore(ack, setErrs)
		return false, fmtErr("ssf", "the poll answered %d: %s", status, clip(jsonCompact(parsed), 300))
	}
	sets := orderedStringMap(raw, "sets")
	doc, _ := asMap(parsed)
	for _, jti := range sets.order {
		token := sets.values[jti]
		if handleErr := r.handle(jti, token); handleErr != nil {
			if _, later := handleErr.(*retryableSET); later {
				// Neither acknowledged nor refused: delivered again.
				continue
			}
			description := handleErr.Error()
			r.log.Warn("ssf: SET " + jti + " refused: " + description)
			errCodeName := "invalid_request"
			if oe, ok := handleErr.(*OidcError); ok && oe.Code == "signature" {
				errCodeName = "invalid_key"
			}
			r.mu.Lock()
			r.errs[jti] = map[string]string{"err": errCodeName, "description": description}
			r.mu.Unlock()
			continue
		}
		r.mu.Lock()
		r.ack = append(r.ack, jti)
		r.mu.Unlock()
	}
	return isExactTrue(doc["moreAvailable"]), nil
}

func (r *SignalsReceiver) restore(ack []string, setErrs map[string]map[string]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ack = append(append([]string(nil), ack...), r.ack...)
	if r.errs == nil {
		r.errs = map[string]map[string]string{}
	}
	for k, v := range setErrs {
		if _, ok := r.errs[k]; !ok {
			r.errs[k] = v
		}
	}
}

type orderedMap struct {
	order  []string
	values map[string]string
}

func orderedStringMap(raw, key string) orderedMap {
	out := orderedMap{values: map[string]string{}}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return out
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return out
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return out
		}
		name, _ := keyTok.(string)
		if name != key {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return out
			}
			continue
		}
		objTok, err := dec.Token()
		if err != nil {
			return out
		}
		if delim, ok := objTok.(json.Delim); !ok || delim != '{' {
			return out
		}
		for dec.More() {
			jt, err := dec.Token()
			if err != nil {
				return out
			}
			jti, _ := jt.(string)
			var token string
			if err := dec.Decode(&token); err != nil {
				return out
			}
			out.order = append(out.order, jti)
			out.values[jti] = token
		}
		_, _ = dec.Token()
		return out
	}
	return out
}

func (r *SignalsReceiver) handle(jti, token string) error {
	keys, err := r.jwks(false)
	if err != nil {
		return err
	}
	header, payload, err := VerifyCompactJWS(token, keys)
	if err != nil {
		if oe, ok := err.(*OidcError); ok && oe.Code == "signature" && (strings.Contains(oe.Message, "publishes no") || strings.Contains(oe.Message, "does not verify")) {
			keys, keyErr := r.jwks(true)
			if keyErr != nil {
				return err
			}
			header, payload, err = VerifyCompactJWS(token, keys)
			if err != nil {
				return err
			}
		} else {
			return err
		}
	}
	if header["typ"] != nil && strings.ToLower(sprint(header["typ"])) != "secevent+jwt" {
		return fmtErr("validation", "the SET's typ is %v", header["typ"])
	}
	r.mu.Lock()
	issuer := sprint(r.config["issuer"])
	stream := r.stream
	r.mu.Unlock()
	if payload["iss"] != issuer {
		return fmtErr("validation", "the SET was issued by %v, not %s", payload["iss"], issuer)
	}
	rawAud := stream["aud"]
	var want []string
	if list, ok := rawAud.([]any); ok {
		for _, item := range list {
			want = append(want, sprint(item))
		}
	} else if rawAud != nil && sprint(rawAud) != "" {
		want = []string{sprint(rawAud)}
	}
	got := payload["aud"]
	var aud []string
	if list, ok := got.([]any); ok {
		for _, item := range list {
			aud = append(aud, sprint(item))
		}
	} else if got != nil {
		aud = []string{sprint(got)}
	}
	if len(want) > 0 && !overlaps(aud, want) {
		return fmtErr("validation", "the SET is for %s, not this stream", strings.Join(aud, ", "))
	}
	if payload["jti"] != nil && payload["jti"] != jti {
		return errCode("validation", "the SET's jti is not the one it was delivered under")
	}
	events, ok := asMap(payload["events"])
	if !ok || len(events) == 0 {
		return errCode("validation", "the SET carries no events")
	}
	r.mu.Lock()
	pending := r.retrying[jti]
	_, past := r.pastBound[jti]
	r.mu.Unlock()
	if past {
		// Given up on already, its removals kept here: refused again.
		return fmtErr("ssf", "the session cache could not be updated for this SET")
	}
	if pending != nil {
		// Delivered again after a cache removal failed: the rest of the
		// SET (ending local sessions, the handlers) has been done; only
		// the removals are tried again.
		return r.retryCache(jti, pending.ops)
	}
	// A removal, now or retried later, ends only sessions created by the
	// time of the event (its iat, or its arrival) and a minute of skew: a
	// sign-in after the event is not one it names.
	// The earlier of the two, so that a SET claiming a time in the future
	// cannot reach sessions created after it arrived. Retries keep this
	// first value.
	notAfter := nowSec() + revocationSkewSec
	if iat, ok := asFloat(payload["iat"]); ok && iat > 0 && iat+revocationSkewSec < notAfter {
		notAfter = iat + revocationSkewSec
	}
	var failed []cacheRevocation
	var failure error
	for eventType, body := range events {
		bodyMap, _ := asMap(body)
		var subjectSrc map[string]any
		if payload["sub_id"] != nil {
			subjectSrc, _ = asMap(payload["sub_id"])
		} else if bodyMap != nil {
			subjectSrc, _ = asMap(bodyMap["subject"])
		}
		subject := SubjectOf(subjectSrc, issuer)
		sessions := r.sessionsFor(eventType, subject)
		ends := containsString(r.endOn, eventType) && len(sessions) > 0
		event := SignalEvent{
			Type:     eventType,
			Payload:  bodyMap,
			Subject:  subject,
			JTI:      jti,
			Sessions: append([]string(nil), sessions...),
			Ended:    ends,
		}
		if event.Payload == nil {
			event.Payload = map[string]any{}
		}
		if iat, ok := asFloat(payload["iat"]); ok {
			event.IAT = &iat
		}
		if txn, ok := payload["txn"].(string); ok {
			event.Txn = txn
		}
		// The library's own removals run first, so that an application
		// callback that throws cannot leave them undone; the callback then
		// finds the sessions already removed.
		// When one removal fails after others succeeded, the callback is
		// told of the ones removed (they have left the index, so a
		// redelivery would never name them), and the rest are retried; a
		// retry that removes them tells the callback of those.
		toEnd := sessions
		if ends {
			op := cacheRevocation{event: eventType, notAfter: notAfter, ended: event, listed: true}
			var removed []string
			for _, localID := range sessions {
				r.Untrack(localID)
				if err := r.removeLocal(localID, notAfter); err != nil {
					op.localIDs = append(op.localIDs, localID)
					op.captured = capturedFrom(op.captured, err)
					failure = err
					continue
				}
				removed = append(removed, localID)
			}
			if len(op.localIDs) > 0 {
				failed = append(failed, op)
				toEnd = removed
			}
		}
		if err := r.revokeCached(eventType, subject, notAfter); err != nil {
			failed = append(failed, cacheRevocation{event: eventType, subject: subject, revoke: true, notAfter: notAfter, captured: capturedFrom(nil, err), listed: listed(err)})
			failure = err
		}
		if ends && len(toEnd) > 0 {
			told := event
			told.Sessions = append([]string(nil), toEnd...)
			r.tellEnded(jti, told)
		}
		r.mu.Lock()
		handlers := append([]func(SignalEvent){}, r.handlers[eventType]...)
		star := append([]func(SignalEvent){}, r.handlers["*"]...)
		r.mu.Unlock()
		for _, handler := range append(handlers, star...) {
			func(handler func(SignalEvent)) {
				defer func() {
					if recovered := recover(); recovered != nil {
						r.log.Error(fmt.Sprintf("ssf: a handler for %s threw (SET %s is still acknowledged): %v", eventType, jti, recovered))
					}
				}()
				handler(event)
			}(handler)
		}
	}
	if len(failed) > 0 {
		return r.cacheFailed(jti, failed, failure)
	}
	return nil
}

// cacheRetryLimit is how long a SET whose cache removals fail is left
// unacknowledged, from the first failure, before it is refused and its
// removals are kept here instead.
const cacheRetryLimit = 15 * time.Minute

// maxCacheRetries bounds the SETs being retried, the SETs given up on, and
// the removals kept locally. A variable only so that a test can lower it.
var maxCacheRetries = 10000

// The removals kept locally are retried at each poll within this budget,
// starting where the last poll stopped.
var (
	localRetryBatchSize = 100
	localRetryBudget    = 2 * time.Second
)

// revocationSkewSec is how long after an event's time a session may have
// been created and still be one the event ends.
const revocationSkewSec = 60.0

// cacheRevocation is one removal to make again: the cached sessions of a
// subject, or the cache entries of local sessions already ended.
type cacheRevocation struct {
	// ended is the event as the callback saw it, for telling it of the
	// local sessions a retry removes.
	ended    SignalEvent
	event    string
	subject  map[string]string
	revoke   bool
	localIDs []string
	// notAfter is the latest creation time (Unix seconds) of a session
	// this removal ends: the event's iat, or its arrival, plus the skew.
	notAfter float64
	// captured are the sessions the first failed attempt could not open,
	// with their sign-in markers. pastBound is set once the SET is given
	// up on: each attempt then deletes those that still carry the same
	// marker, and no longer fails over a session it cannot open.
	captured  []unreadEntry
	pastBound bool
	// listed is set once an attempt has read the list of sessions the
	// removal names; the first such attempt's unreadable sessions are the
	// capture. A removal of local sessions is listed from the start.
	listed bool
	// deadline is when a removal kept past the bound is dropped.
	deadline time.Time
}

// capturedFrom adds to entries the sessions err could not open.
func capturedFrom(entries []unreadEntry, err error) []unreadEntry {
	var unread *unreadError
	if !errors.As(err, &unread) {
		return entries
	}
	for _, entry := range unread.entries {
		known := false
		for _, held := range entries {
			if held == entry {
				known = true
				break
			}
		}
		if !known {
			entries = append(entries, entry)
		}
	}
	return entries
}

// onlyUnread says whether err is only sessions that could not be opened.
func onlyUnread(err error) bool {
	var unread *unreadError
	return errors.As(err, &unread) && unread.other == nil
}

type cacheRetry struct {
	first    time.Time
	attempts int
	ops      []cacheRevocation
}

// retryableSET is a SET to leave unacknowledged, so that the transmitter
// delivers it again: the event was taken, and removing what it names from
// the session cache failed (a store error, a key this process does not
// hold, contention).
type retryableSET struct{ cause error }

func (e *retryableSET) Error() string {
	return "the session cache could not be updated, and the SET will be taken again: " + e.cause.Error()
}

// apply makes one removal, answering what is still left to do.
func (r *SignalsReceiver) apply(op cacheRevocation) (*cacheRevocation, error) {
	left := cacheRevocation{event: op.event, subject: op.subject, notAfter: op.notAfter, ended: op.ended, captured: op.captured, pastBound: op.pastBound, listed: op.listed, deadline: op.deadline}
	var failure error
	if op.pastBound && op.listed && len(op.captured) > 0 {
		// Past the bound: what the first failure could not open goes if
		// it is still the same sign-in, by compare-and-set; a newer
		// sign-in in the slot is kept.
		if err := r.removeMarked(op.captured); err != nil {
			failure = err
		}
	}
	var removed []string
	for _, localID := range op.localIDs {
		err := r.removeLocal(localID, op.notAfter)
		if err != nil && !op.listed {
			left.captured = capturedFrom(left.captured, err)
		}
		if err != nil && !(op.pastBound && onlyUnread(err)) {
			left.localIDs = append(left.localIDs, localID)
			failure = err
			continue
		}
		removed = append(removed, localID)
	}
	if len(op.localIDs) > 0 {
		left.listed = true
	}
	if len(removed) > 0 {
		told := op.ended
		told.Sessions = removed
		r.tellEnded(told.JTI, told)
	}
	if op.revoke {
		err := r.revokeCached(op.event, op.subject, op.notAfter)
		ok := err == nil
		if !op.listed && listed(err) {
			// The first attempt that reads the list: what it could not
			// open is the capture, and past the bound it goes now.
			left.listed = true
			left.captured = capturedFrom(left.captured, err)
			if op.pastBound {
				// The capture is new: its sessions get the whole
				// lifetime again.
				left.deadline = r.keptDeadline(time.Time{})
			}
			if op.pastBound && len(left.captured) > 0 {
				if markErr := r.removeMarked(left.captured); markErr != nil {
					failure = markErr
				}
			}
		}
		if err != nil && op.pastBound && left.listed && onlyUnread(err) {
			// Past the bound, a session it cannot open that was not
			// captured is a newer sign-in: kept, and not a failure.
			ok = true
		}
		if !ok {
			left.revoke = true
			failure = err
		}
	}
	if failure == nil {
		return nil, nil
	}
	return &left, failure
}

func (r *SignalsReceiver) retryCache(jti string, ops []cacheRevocation) error {
	var failed []cacheRevocation
	var failure error
	for _, op := range ops {
		if left, err := r.apply(op); err != nil {
			failed = append(failed, *left)
			failure = err
		}
	}
	if len(failed) > 0 {
		return r.cacheFailed(jti, failed, failure)
	}
	r.mu.Lock()
	delete(r.retrying, jti)
	r.mu.Unlock()
	return nil
}

// cacheFailed records a failed attempt. Within cacheRetryLimit of the
// first failure the SET is left for the transmitter to deliver again;
// past it, the SET is refused and its removals are kept on the local
// list, re-applied at every poll.
func (r *SignalsReceiver) cacheFailed(jti string, ops []cacheRevocation, cause error) error {
	r.mu.Lock()
	if r.retrying == nil {
		r.retrying = map[string]*cacheRetry{}
	}
	if _, past := r.pastBound[jti]; past {
		// Evicted from the map, or given up on, before: past the bound.
		r.keepLocallyLocked(r.pastTheBound(ops, time.Time{}))
		r.mu.Unlock()
		return fmtErr("ssf", "the session cache could not be updated for this SET")
	}
	pending := r.retrying[jti]
	if pending == nil {
		pending = &cacheRetry{first: time.Now()}
		// The map of first failures is bounded: the oldest SET in it is
		// given up on to make room, as if past the limit.
		for len(r.retrying) >= maxCacheRetries && len(r.retryOrder) > 0 {
			oldest := r.retryOrder[0]
			r.retryOrder = r.retryOrder[1:]
			if evicted := r.retrying[oldest]; evicted != nil {
				delete(r.retrying, oldest)
				r.giveUpLocked(oldest, r.pastTheBound(evicted.ops, evicted.first))
				r.logGiveUp(oldest, evicted.ops, evicted.attempts, "too many SETs are waiting for the session cache")
			}
		}
		r.retryOrder = append(r.retryOrder, jti)
		if len(r.retryOrder) > 2*maxCacheRetries {
			kept := r.retryOrder[:0]
			for _, one := range r.retryOrder {
				if r.retrying[one] != nil || one == jti {
					kept = append(kept, one)
				}
			}
			r.retryOrder = kept
		}
	}
	pending.attempts++
	pending.ops = ops
	// Past the bound also when the event itself is older than the limit
	// (its iat, or its arrival when earlier), so a jti no longer
	// remembered here never gets a fresh window.
	eventTime := 0.0
	for _, op := range ops {
		if at := op.notAfter - revocationSkewSec; op.notAfter > 0 && (eventTime == 0 || at < eventTime) {
			eventTime = at
		}
	}
	tooOld := eventTime > 0 && nowSec()-eventTime > cacheRetryLimit.Seconds()
	if !tooOld && time.Since(pending.first) < cacheRetryLimit {
		r.retrying[jti] = pending
		r.mu.Unlock()
		return &retryableSET{cause: cause}
	}
	delete(r.retrying, jti)
	r.giveUpLocked(jti, r.pastTheBound(ops, pending.first))
	attempts := pending.attempts
	r.mu.Unlock()
	r.logGiveUp(jti, ops, attempts, cause.Error())
	return fmtErr("ssf", "the session cache could not be updated for this SET")
}

type expiredRetry struct {
	jti      string
	ops      []cacheRevocation
	attempts int
}

// expireRetryingLocked gives up on SETs that first failed more than
// cacheRetryLimit ago and were not delivered again, at most limit of them
// from the oldest: their removals join the local list, and they are logged
// once the lock is released.
func (r *SignalsReceiver) expireRetryingLocked(limit int) []expiredRetry {
	var out []expiredRetry
	for checked := 0; checked < limit && len(r.retryOrder) > 0; checked++ {
		jti := r.retryOrder[0]
		pending := r.retrying[jti]
		if pending != nil && time.Since(pending.first) < cacheRetryLimit {
			break
		}
		r.retryOrder = r.retryOrder[1:]
		if pending == nil {
			// Taken or given up on already.
			continue
		}
		delete(r.retrying, jti)
		r.giveUpLocked(jti, r.pastTheBound(pending.ops, pending.first))
		out = append(out, expiredRetry{jti: jti, ops: pending.ops, attempts: pending.attempts})
	}
	return out
}

// pastTheBound is ops given up on: each is past the bound, keeps what its
// first listed attempt could not open, and is dropped at its deadline.
// first is the SET's first failure (zero: not known).
func (r *SignalsReceiver) pastTheBound(ops []cacheRevocation, first time.Time) []cacheRevocation {
	out := make([]cacheRevocation, 0, len(ops))
	for _, op := range ops {
		if !op.pastBound {
			op.pastBound = true
			op.deadline = r.keptDeadline(first)
		}
		out = append(out, op)
	}
	return out
}

// keptDeadline is when a removal kept past the bound is dropped: the
// later of the bound (first failure + cacheRetryLimit) and now, plus the
// sessions' absolute lifetime (30 days without one) and the skew. By then
// every session it could name has expired, wherever its lifetime began.
func (r *SignalsReceiver) keptDeadline(first time.Time) time.Time {
	lifetime := 30 * 24 * time.Hour
	rp := r.cache
	if rp == nil {
		rp = r.client
	}
	if rp != nil {
		if _, absolute := rp.lifetimes(); absolute > 0 {
			lifetime = time.Duration(absolute * float64(time.Second))
		}
	}
	from := time.Now()
	if bound := first.Add(cacheRetryLimit); !first.IsZero() && bound.After(from) {
		from = bound
	}
	return from.Add(lifetime + time.Duration(revocationSkewSec)*time.Second)
}

// removeMarked deletes the captured sessions that still carry their
// marker, through the relying party that holds the cache.
func (r *SignalsReceiver) removeMarked(entries []unreadEntry) error {
	rp := r.cache
	if rp == nil {
		rp = r.client
	}
	if rp == nil {
		return nil
	}
	return rp.removeMarked(entries)
}

// giveUpLocked keeps a SET's removals locally and remembers its jti, so a
// later delivery of it is refused rather than taken again.
func (r *SignalsReceiver) giveUpLocked(jti string, ops []cacheRevocation) {
	if r.pastBound == nil {
		r.pastBound = map[string]struct{}{}
	}
	if _, known := r.pastBound[jti]; !known {
		r.pastBound[jti] = struct{}{}
		r.pastOrder = append(r.pastOrder, jti)
		for len(r.pastOrder) > maxCacheRetries {
			delete(r.pastBound, r.pastOrder[0])
			r.pastOrder = r.pastOrder[1:]
		}
	}
	r.keepLocallyLocked(ops)
}

func (r *SignalsReceiver) logGiveUp(jti string, ops []cacheRevocation, attempts int, cause string) {
	events := make([]string, 0, len(ops))
	for _, op := range ops {
		events = append(events, op.event)
	}
	r.log.Error(fmt.Sprintf("ssf: SET %s (%s): the session cache was not updated after %d attempts; the SET is refused and the removal is kept here and tried at every poll: %s", jti, strings.Join(events, ", "), attempts, cause))
}

func (r *SignalsReceiver) keepLocallyLocked(ops []cacheRevocation) {
	r.localRetries = append(r.localRetries, ops...)
	if over := len(r.localRetries) - maxCacheRetries; over > 0 {
		dropped := r.localRetries[:over]
		r.localRetries = append([]cacheRevocation(nil), r.localRetries[over:]...)
		events := make([]string, 0, len(dropped))
		for _, op := range dropped {
			events = append(events, op.event)
		}
		// Logged under the receiver's lock: the logger is the
		// application's, and is not expected to call back in.
		r.log.Error(fmt.Sprintf("ssf: %d kept session cache removals were dropped, the oldest first, because the list is full (%s)", over, strings.Join(events, ", ")))
	}
}

// reapplyLocalRetries tries kept removals again, at most localRetryBatchSize
// of them or for localRetryBudget, from the front of the list; what is
// tried and still fails goes to the back, so the next poll starts with the
// ones not tried.
func (r *SignalsReceiver) reapplyLocalRetries() {
	r.mu.Lock()
	expired := r.expireRetryingLocked(localRetryBatchSize)
	var lapsed []cacheRevocation
	kept := r.localRetries[:0]
	now := time.Now()
	for _, op := range r.localRetries {
		if !op.deadline.IsZero() && now.After(op.deadline) {
			lapsed = append(lapsed, op)
			continue
		}
		kept = append(kept, op)
	}
	r.localRetries = kept
	n := len(r.localRetries)
	if n > localRetryBatchSize {
		n = localRetryBatchSize
	}
	batch := append([]cacheRevocation(nil), r.localRetries[:n]...)
	r.localRetries = append([]cacheRevocation(nil), r.localRetries[n:]...)
	r.mu.Unlock()
	for _, op := range lapsed {
		r.log.Error(fmt.Sprintf("ssf: a kept session cache removal (%s) was dropped at its deadline; every session it could name has expired", op.event))
	}
	if len(batch) == 0 {
		for _, one := range expired {
			r.logGiveUp(one.jti, one.ops, one.attempts, "no delivery of it succeeded within "+cacheRetryLimit.String())
		}
		return
	}
	deadline := time.Now().Add(localRetryBudget)
	var left, untried []cacheRevocation
	for i, op := range batch {
		if time.Now().After(deadline) {
			untried = batch[i:]
			break
		}
		if rest, err := r.apply(op); err != nil {
			left = append(left, *rest)
		}
	}
	r.mu.Lock()
	rest := len(r.localRetries)
	r.localRetries = append(append(untried, r.localRetries...), left...)
	// The budget ran out with removals still waiting their turn: said
	// once, until the list is next empty.
	exhausted := len(untried) > 0 || rest > 0
	tell := exhausted && !r.budgetLogged
	if exhausted {
		r.budgetLogged = true
	}
	if len(r.localRetries) == 0 {
		r.budgetLogged = false
	}
	waiting := len(r.localRetries)
	r.mu.Unlock()
	for _, one := range expired {
		r.logGiveUp(one.jti, one.ops, one.attempts, "no delivery of it succeeded within "+cacheRetryLimit.String())
	}
	if tell {
		r.log.Warn(fmt.Sprintf("ssf: %d kept session cache removals are waiting; each poll retries at most %d of them or for %s", waiting, localRetryBatchSize, localRetryBudget))
	}
}

// removeLocal removes a local session the event ends from the relying
// party's cache, when the receiver has one; a test can replace it.
func (r *SignalsReceiver) removeLocal(localID string, notAfter float64) error {
	if r.removeLocalHook != nil {
		return r.removeLocalHook(localID, notAfter)
	}
	if r.client == nil {
		return nil
	}
	return r.client.removeSessionCreatedBy(localID, notAfter)
}

// tellEnded calls the application's onEndSessions after the library's own
// removals; a callback that panics is logged, and the SET is still
// acknowledged.
func (r *SignalsReceiver) tellEnded(jti string, event SignalEvent) {
	defer func() {
		if recovered := recover(); recovered != nil {
			r.log.Error(fmt.Sprintf("ssf: onEndSessions threw for %s (SET %s is still acknowledged): %v", event.Type, jti, recovered))
		}
	}()
	r.onEnd(event.Sessions, event)
}

// revokeCached removes the session cache entries an event names, through
// the store, whether or not the event ends local sessions (endOn): a
// credential or claims change leaves the application's own session alone,
// and its next SessionAccessToken signs in again.
func (r *SignalsReceiver) revokeCached(eventType string, subject map[string]string, notAfter float64) error {
	if r.cache == nil || !containsString(CacheRevocationEvents, eventType) {
		return nil
	}
	// Only session-revoked names one provider session; every other event
	// (account disabled, credential compromise, ...) is about the person,
	// so all of their sessions go even when the subject also names a sid.
	sid, sub, email := subject["idpSession"], subject["person"], subject["email"]
	onlySession := eventType == Event["sessionRevoked"]
	if !onlySession && (sub != "" || email != "") {
		sid = ""
	}
	_, err := r.cache.revokeCreatedBy(sid, sub, email, onlySession, notAfter)
	return err
}

func overlaps(got, want []string) bool {
	for _, one := range got {
		if containsString(want, one) {
			return true
		}
	}
	return false
}

func (r *SignalsReceiver) sessionsFor(eventType string, subject map[string]string) []string {
	if eventType == Event["verification"] || eventType == Event["streamUpdated"] {
		return []string{}
	}
	// Only session-revoked is about one provider session. Every other
	// event (account disabled, credential compromise, ...) is about the
	// person, so it ends all of their sessions even when the subject also
	// names one session.
	if eventType == Event["sessionRevoked"] && subject["idpSession"] != "" {
		return r.index.ByIDPSession(subject["idpSession"])
	}
	if subject["person"] != "" {
		return r.index.ByPerson(subject["person"])
	}
	if subject["email"] != "" {
		return r.index.ByEmail(subject["email"])
	}
	if subject["idpSession"] != "" {
		// An account-wide event that names only a provider session ends
		// every session of the people who own the sessions filed under
		// it; only when no owner is known, the sessions of that sid.
		found := r.index.find(r.index.key("i", subject["idpSession"]))
		seen := map[string]bool{}
		out := []string{}
		for _, owner := range found {
			person, email := stringOf(owner["person"]), stringOf(owner["email"])
			if person == "" && email == "" {
				continue
			}
			for _, id := range localIDsOf(r.index.sessionsNaming(person, email)) {
				if !seen[id] {
					seen[id] = true
					out = append(out, id)
				}
			}
		}
		for _, id := range localIDsOf(found) {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
		return out
	}
	return []string{}
}

// Verify asks the transmitter for a verification event.
func (r *SignalsReceiver) Verify(state string) error {
	r.mu.Lock()
	endpoint := ""
	if r.config != nil {
		endpoint = sprint(r.config["verification_endpoint"])
	}
	streamID := sprint(r.stream["stream_id"])
	r.mu.Unlock()
	if endpoint == "" {
		return errCode("ssf", "the transmitter publishes no verification_endpoint")
	}
	body := map[string]any{"stream_id": streamID}
	if state != "" {
		body["state"] = state
	}
	status, _, _, err := r.call("POST", endpoint, body)
	if err != nil {
		return err
	}
	if status != 200 && status != 204 {
		return fmtErr("ssf", "verification answered %d", status)
	}
	return nil
}

func subjectsOn(party *RelyingParty) bool {
	if party == nil {
		return true
	}
	ssf, ok := asMap(party.config["ssf"])
	if !ok {
		return true
	}
	value, present := ssf["addSubjects"]
	if !present {
		return true
	}
	flag, isBool := value.(bool)
	if !isBool {
		return true
	}
	return flag
}

func (r *SignalsReceiver) withRequestedEvents(stream map[string]any, endpoint string) (map[string]any, error) {
	requested, ok := eventNames(stream["events_requested"])
	if !ok {
		requested, ok = eventNames(stream["events_delivered"])
	}
	if !ok {
		return stream, nil
	}
	var missing []string
	for _, event := range r.eventsRequested {
		if !containsString(requested, event) {
			missing = append(missing, event)
		}
	}
	if len(missing) == 0 {
		return stream, nil
	}
	body := map[string]any{
		"stream_id":        stream["stream_id"],
		"events_requested": append(append([]string{}, requested...), missing...),
	}
	status, parsed, _, err := r.call("PATCH", endpoint, body)
	if err != nil {
		r.log.Warn(fmt.Sprintf("ssf: adding %s to stream %s failed: %s", strings.Join(missing, ", "), sprint(stream["stream_id"]), err.Error()))
		return stream, nil
	}
	updated, _ := asMap(parsed)
	if status == 200 && updated != nil && sprint(updated["stream_id"]) == sprint(stream["stream_id"]) {
		if updated["delivery"] == nil && stream["delivery"] != nil {
			updated["delivery"] = stream["delivery"]
		}
		return updated, nil
	}
	r.log.Warn(fmt.Sprintf("ssf: adding %s to stream %s answered %d: %s", strings.Join(missing, ", "), sprint(stream["stream_id"]), status, clip(jsonCompact(parsed), 300)))
	return stream, nil
}

func eventNames(value any) ([]string, bool) {
	list, ok := asStringList(value)
	if !ok {
		return nil, false
	}
	return list, true
}

func (r *SignalsReceiver) policyEvent(event SignalEvent) {
	defer func() {
		if recovered := recover(); recovered != nil {
			r.log.Warn(fmt.Sprintf("ssf: handing pep-policies-changed to the PEP failed: %v", recovered))
		}
	}()
	if r.client == nil || r.client.embedded == nil {
		return
	}
	r.client.embedded.onPolicyEvent(event.Payload)
}

func (r *SignalsReceiver) rememberPepStream(stream map[string]any) {
	if !wantsEvents(r.client) {
		return
	}
	delivered, deliveredKnown := containsPolicy(stream["events_delivered"])
	requested, requestedKnown := containsPolicy(stream["events_requested"])
	carried := true
	if deliveredKnown {
		carried = delivered
	} else if requestedKnown {
		carried = requested
	}
	state := pepStreamRequested
	if !carried {
		state = pepStreamExcluded
	}
	r.mu.Lock()
	r.pepStream = &state
	r.mu.Unlock()
}

func containsPolicy(value any) (bool, bool) {
	list, ok := eventNames(value)
	if !ok {
		return false, false
	}
	return containsString(list, policiesChangedEvent), true
}

func (r *SignalsReceiver) pepStreamCopy() *string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pepStream == nil {
		return nil
	}
	state := *r.pepStream
	return &state
}

func (r *SignalsReceiver) reportPep(state *string) {
	defer func() {
		if recovered := recover(); recovered != nil {
			r.log.Warn(fmt.Sprintf("ssf: reporting the PEP's stream failed: %v", recovered))
		}
	}()
	if !wantsEvents(r.client) || state == nil {
		return
	}
	r.client.embedded.setEventStream(*state)
}

func (r *SignalsReceiver) applicationAdded() {
	if !r.subjectsOn || !wantsEvents(r.client) {
		return
	}
	application := r.client.embedded.application()
	if application == "" {
		return
	}
	where := r.subjectEndpoint("add_subject_endpoint")
	if where == nil {
		return
	}
	r.subjectCall(where.endpoint, map[string]any{
		"stream_id": where.streamID,
		"subject":   map[string]any{"format": "opaque", "id": application},
		"verified":  true,
	}, fmt.Sprintf("Add Subject (opaque) for the application on stream %s", where.streamID))
}

func (r *SignalsReceiver) subjectAdded(session map[string]any) {
	if !r.subjectsOn {
		return
	}
	r.addedMu.Lock()
	defer r.addedMu.Unlock()
	r.subjectAddedHeld(session)
}

func (r *SignalsReceiver) subjectAddedHeld(session map[string]any) {
	where := r.subjectEndpoint("add_subject_endpoint")
	if where == nil {
		return
	}
	subject := r.subjectOfSession(session)
	if subject == nil {
		return
	}
	key := subjectKey(subject)
	if key == "" || r.added[key] {
		return
	}
	if r.subjectCall(where.endpoint, map[string]any{
		"stream_id": where.streamID,
		"subject":   subject,
		"verified":  true,
	}, fmt.Sprintf("Add Subject (%s) for a signed-in person on stream %s", sprint(subject["format"]), where.streamID)) {
		r.added[key] = true
	}
}

func (r *SignalsReceiver) subjectGone(session map[string]any) {
	if !r.subjectsOn {
		return
	}
	r.addedMu.Lock()
	defer r.addedMu.Unlock()
	subject := r.subjectOfSession(session)
	if subject == nil {
		return
	}
	key := subjectKey(subject)
	if key == "" || !r.added[key] {
		return
	}
	// Another live session still names this subject: look among the
	// sessions filed under it, not through the whole index.
	person, email := "", ""
	if subject["format"] == "iss_sub" {
		person = sprint(subject["sub"])
	} else {
		email = sprint(subject["email"])
	}
	for _, other := range r.index.sessionsNaming(person, email) {
		still := r.subjectOfSession(other)
		if still != nil && subjectKey(still) == key {
			return
		}
	}
	where := r.subjectEndpoint("remove_subject_endpoint")
	if where == nil {
		return
	}
	delete(r.added, key)
	r.subjectCall(where.endpoint, map[string]any{
		"stream_id": where.streamID,
		"subject":   subject,
	}, fmt.Sprintf("Remove Subject (%s) for a signed-out person on stream %s", sprint(subject["format"]), where.streamID))
}

type subjectWhere struct {
	endpoint string
	streamID string
}

func (r *SignalsReceiver) subjectEndpoint(name string) *subjectWhere {
	r.mu.Lock()
	running := r.running
	endpoint := ""
	if r.config != nil {
		endpoint = sprint(r.config[name])
	}
	streamID := sprint(r.stream["stream_id"])
	r.mu.Unlock()
	if !running || endpoint == "" || streamID == "" {
		return nil
	}
	return &subjectWhere{endpoint: endpoint, streamID: streamID}
}

func (r *SignalsReceiver) subjectOfSession(session map[string]any) map[string]any {
	if session == nil {
		return nil
	}
	r.mu.Lock()
	issuer := ""
	if r.config != nil {
		issuer = sprint(r.config["issuer"])
	}
	r.mu.Unlock()
	if person, ok := session["person"].(string); ok && person != "" {
		if issuer == "" {
			return nil
		}
		return map[string]any{"format": "iss_sub", "iss": issuer, "sub": person}
	}
	if email, ok := session["email"].(string); ok && email != "" {
		return map[string]any{"format": "email", "email": strings.ToLower(email)}
	}
	return nil
}

func subjectKey(subject map[string]any) string {
	raw, err := json.Marshal(subject)
	if err != nil {
		return ""
	}
	return string(raw)
}

func (r *SignalsReceiver) subjectCall(endpoint string, body map[string]any, what string) bool {
	status, parsed, _, err := r.call("POST", endpoint, body)
	if err != nil {
		r.log.Warn(fmt.Sprintf("ssf: %s failed: %s", what, err.Error()))
		return false
	}
	if status == 200 || status == 201 || status == 204 {
		return true
	}
	r.log.Warn(fmt.Sprintf("ssf: %s answered %d: %s", what, status, clip(jsonCompact(parsed), 300)))
	return false
}

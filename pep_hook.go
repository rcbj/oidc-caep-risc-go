// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

// The embedded iya-sts PEP is OPTIONAL (rcbj/iya-sts#1206). It is compiled
// only with the build tag iyapep, which is what links
// github.com/rcbj/iya-pep-go: pep.go holds it, and pep_off.go refuses a pep
// section in a build without it, as the Rust library refuses one without
// its `pep` feature. This file is what the rest of the library sees of it,
// so nothing outside pep.go names the package.

// pepTag is the build tag that compiles the embedded PEP.
const pepTag = "iyapep"

// policiesChangedEvent is the Shared Signals event that tells the PEP its
// policies changed (iya-pep-go's pep.PoliciesChangedEvent; pep_test.go
// holds the two equal).
const policiesChangedEvent = "urn:iya:sts:secevent:event-type:pep-policies-changed"

// What the host's signal stream can do for the PEP (iya-pep-go's
// pep.EventStream values).
const (
	pepStreamRequested = "requested"
	pepStreamExcluded  = "excluded"
	pepStreamDown      = "down"
)

// embeddedPEP is the PEP as the relying party and the signals receiver use it.
type embeddedPEP interface {
	Start() error
	Close()
	// wantsEvents: local mode, or a central Permit cache, is helped by
	// pep-policies-changed.
	wantsEvents() bool
	// application is the application the PEP is bound to.
	application() string
	onPolicyEvent(payload map[string]any)
	setEventStream(state string)
}

// Close stops the embedded PEP. A client with no pep section has nothing to stop.
func (rp *RelyingParty) Close() {
	if rp == nil || rp.embedded == nil {
		return
	}
	rp.embedded.Close()
}

func wantsEvents(rp *RelyingParty) bool {
	if rp == nil || rp.embedded == nil {
		return false
	}
	return rp.embedded.wantsEvents()
}

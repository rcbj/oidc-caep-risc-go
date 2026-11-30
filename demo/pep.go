// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build iyapep

package main

import (
	"github.com/rcbj/iya-pep-go"
	oidc "github.com/rcbj/oidc-caep-risc-go"
)

// The demo's protected pages, with the embedded PEP compiled in (the iyapep
// build tag; the demo image builds with it). pep_off.go is the build without.

func hasPep(rp *oidc.RelyingParty) bool { return rp != nil && rp.Pep() != nil }

func pepStatusOf(rp *oidc.RelyingParty) any {
	if !hasPep(rp) {
		return nil
	}
	return rp.Pep().Status()
}

// pepDecide is whether the PEP permits the access, and the HTTP status it
// chose: 200 for a Permit, 403 for anything else.
func pepDecide(rp *oidc.RelyingParty, login *oidc.Login, info map[string]any, action, resourceType, resourceID string) (bool, int) {
	decision := rp.Decide(login, pep.Access{}.Of(action, resourceType, resourceID), info)
	return decision.IsPermit(), decision.HTTPStatus()
}

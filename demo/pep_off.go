// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build !iyapep

package main

import (
	"net/http"

	oidc "github.com/rcbj/oidc-caep-risc-go"
)

// A demo built without the iyapep tag has no PEP: its protected pages are
// 403, and a pep section in its configuration is refused at load.

func hasPep(*oidc.RelyingParty) bool { return false }

func pepStatusOf(*oidc.RelyingParty) any { return nil }

func pepDecide(*oidc.RelyingParty, *oidc.Login, map[string]any, string, string, string) (bool, int) {
	return false, http.StatusForbidden
}

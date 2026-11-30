// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build !iyapep

package oidc

import "testing"

// Without the iyapep tag a pep section is refused at load, with a message
// naming the tag, and a configuration without one works and links no PEP.
func TestAPepSectionWithoutTheTagIsRefused(t *testing.T) {
	stub := startProvider(t)
	_, err := Create(stub.config(map[string]any{
		"signals": false,
		"pep":     map[string]any{"name": "pep-demo", "assertionKey": "/nowhere/pep.pem"},
	}))
	wantErr(t, err, "-tags iyapep")
	rp := mustCreate(t, stub.config(map[string]any{"signals": false}))
	if rp.embedded != nil {
		t.Fatal("a build without the tag holds a PEP")
	}
	rp.Close()
}

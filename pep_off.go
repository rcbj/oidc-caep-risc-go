// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//go:build !iyapep

package oidc

// pepMissingMessage refuses a pep section in a build without the embedded
// PEP, and says how to get one.
const pepMissingMessage = "pep is configured, and this build has no embedded PEP: build with -tags " +
	pepTag + " (github.com/rcbj/iya-pep-go)"

// buildEmbedded: without the iyapep tag a pep section is refused at load,
// never ignored, because ignoring it would leave the routes it guards open.
func buildEmbedded(config, _ map[string]any, _ *dpopKey) (embeddedPEP, error) {
	if raw, present := config["pep"]; present && raw != nil {
		return nil, errCode("config", pepMissingMessage)
	}
	return nil, nil
}

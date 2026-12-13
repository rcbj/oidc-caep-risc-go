// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// verifyWithJWK verifies with the library's own verifier (VerifySignature).
func verifyWithJWK(t *testing.T, jwk map[string]any, alg string, msg, sig []byte) bool {
	t.Helper()
	public, err := PublicKeyFromJWK(jwk)
	if err != nil {
		t.Fatalf("the public JWK cannot be read: %v", err)
	}
	return VerifySignature(public, alg, msg, sig)
}

// writeArtifact writes one iya-sts harness input file (OUTBOUND_SPEC.md
// section 11) when OUTBOUND_ARTIFACTS names a directory.
func writeArtifact(t *testing.T, name string, artifact map[string]any) {
	dir := os.Getenv("OUTBOUND_ARTIFACTS")
	if dir == "" {
		return
	}
	raw, err := json.MarshalIndent(artifact, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

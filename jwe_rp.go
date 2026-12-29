// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"encoding/base64"
	"encoding/json"
	"strings"
)

// privateJWKKid is the kid of a key given as a private JWK, or "".
func privateJWKKid(text string) string {
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "{") {
		return ""
	}
	var jwk map[string]any
	if json.Unmarshal([]byte(trimmed), &jwk) != nil {
		return ""
	}
	return sprint(jwk["kid"])
}

// decryptionKeysFor reads encryptionKeys: the client's private encryption
// JWKs (use enc). Each must carry a kid.
func decryptionKeysFor(config map[string]any) ([]*decryptionKey, error) {
	raw, ok := config["encryptionKeys"]
	if !ok || raw == nil {
		return nil, nil
	}
	list, err := encryptionKeysValue(raw, "")
	if err != nil {
		return nil, err
	}
	keys := make([]*decryptionKey, 0, len(list))
	for _, item := range list {
		jwk, ok := item.(map[string]any)
		if !ok {
			return nil, errCode("config", "encryptionKeys must hold JWK objects")
		}
		key, err := newDecryptionKey(jwk)
		if err != nil {
			return nil, errCause("config", "encryptionKeys: "+err.Error(), err)
		}
		if key.kid == "" {
			return nil, errCode("config", "encryptionKeys: every encryption key needs a kid")
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// EncryptionJWKS is the public JWK Set of the client's encryption keys
// (encryptionKeys), to register with the provider as jwks (with
// id_token_encrypted_response_alg/enc and userinfo_encrypted_response_alg/enc).
func (rp *RelyingParty) EncryptionJWKS() map[string]any {
	keys := []any{}
	for _, key := range rp.decryption {
		keys = append(keys, publicEncryptionJWK(key.jwk))
	}
	return map[string]any{"keys": keys}
}

// openNested decrypts a 5-part JWE ID Token or UserInfo response and returns
// the nested compact JWS (signed, then encrypted). A token that is already a
// JWS is returned as it is; an unsigned inner token is refused.
func (rp *RelyingParty) openNested(token string, userinfo bool) (string, error) {
	if strings.Count(token, ".") != 4 {
		return token, nil
	}
	what, algKey, encKey := "ID Token", "idTokenEncryptedResponseAlg", "idTokenEncryptedResponseEnc"
	if userinfo {
		what, algKey, encKey = "UserInfo response", "userinfoEncryptedResponseAlg", "userinfoEncryptedResponseEnc"
	}
	if len(rp.decryption) == 0 {
		return "", errCode("signature", "the "+what+" is encrypted, and this client has no encryptionKeys")
	}
	opts := jweOptions{AllowCBC: isExactTrue(rp.config["allowCbcJwe"]), Alg: sprint(rp.config[algKey]), Enc: sprint(rp.config[encKey])}
	plaintext, _, err := decryptJWE(token, rp.decryption, opts)
	if err != nil {
		return "", errCause("signature", "the "+what+" cannot be decrypted: "+err.Error(), err)
	}
	inner := strings.TrimSpace(string(plaintext))
	if !isSignedCompactJWS(inner) {
		return "", errCode("signature", "the encrypted "+what+" does not hold a signed JWT (signed, then encrypted, is required)")
	}
	return inner, nil
}

// isSignedCompactJWS reports whether text is a compact JWS with a signature:
// three base64url segments, a JSON header whose alg is not none.
func isSignedCompactJWS(text string) bool {
	parts := strings.Split(text, ".")
	if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		return false
	}
	var header map[string]any
	if json.Unmarshal(raw, &header) != nil {
		return false
	}
	alg := sprint(header["alg"])
	return alg != "" && alg != "none"
}

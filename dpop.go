// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// dpopKey is the relying party's DPoP (RFC 9449) key. Without dpopKey it is a
// P-256 key generated when the client is created, held in memory only, and
// signs ES256. dpopKey names a key of any type the library signs with (PEM
// or private JWK), so several processes can share it; dpopAlg chooses among
// the algorithms that key signs.
type dpopKey struct {
	private *signingKey
	alg     string
	jwk     map[string]string
	jkt     string
	pem     string
}

// dpopEd448Defect is the iya-sts issue that refuses Ed448 DPoP proofs.
const dpopEd448Defect = "rcbj/iya-sts#2708"

func newDPoPKey(text, alg string, advertised []string) (*dpopKey, error) {
	var private *signingKey
	stored := text
	if strings.TrimSpace(text) != "" {
		trimmed := strings.TrimSpace(text)
		if !strings.Contains(trimmed, "-----BEGIN") && !strings.HasPrefix(trimmed, "{") {
			return nil, errCode("config", "dpopKey must be a PEM private key or a private JWK (or file:, env:, or a path in a configuration file)")
		}
		loaded, err := loadSigningKey(text, alg, nil, "dpopKey")
		if err != nil {
			return nil, err
		}
		private = loaded
	} else {
		if alg != "" && alg != "ES256" {
			return nil, fmtErr("config", "dpopAlg %s needs a dpopKey; the generated DPoP key is P-256 (ES256)", alg)
		}
		generated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, errCause("config", "the DPoP key could not be generated: "+err.Error(), err)
		}
		private = &signingKey{kind: keyKindEC, ec: generated}
	}
	if private.kind == keyKindEd448 {
		return nil, errCode("config", "dpopKey is an Ed448 key: iya-sts refuses EdDSA DPoP proofs on Ed448 until "+dpopEd448Defect+"; use an Ed25519, EC or post-quantum key")
	}
	chosen, err := private.chooseAlg(alg, advertised)
	if err != nil {
		return nil, errCause("discovery", "DPoP: "+err.Error(), err)
	}
	pemText, err := private.privatePEM()
	if err != nil {
		return nil, errCause("config", "the DPoP key cannot be encoded: "+err.Error(), err)
	}
	if strings.TrimSpace(stored) == "" || !strings.Contains(stored, "-----BEGIN") {
		stored = pemText
	}
	return &dpopKey{private: private, alg: chosen, jwk: private.publicJWK(), jkt: private.thumbprint(), pem: stored}, nil
}

// HTU is the htu of a proof: the request URL without its query and fragment.
func HTU(rawURL string) string {
	parts, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	path := parts.EscapedPath()
	if path == "" {
		path = "/"
	}
	return strings.ToLower(parts.Scheme) + "://" + strings.ToLower(parts.Host) + path
}

func originOf(rawURL string) string {
	parts, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	return strings.ToLower(parts.Scheme) + "://" + strings.ToLower(parts.Host)
}

// proof is a DPoP proof for one request. accessToken adds ath (a resource request).
func (k *dpopKey) proof(method, rawURL, nonce, accessToken string) (string, error) {
	header := map[string]any{"typ": "dpop+jwt", "alg": k.alg, "jwk": k.jwk}
	claims := map[string]any{
		"jti": uuid4(),
		"htm": strings.ToUpper(method),
		"htu": HTU(rawURL),
		"iat": time.Now().Unix(),
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		claims["ath"] = B64URLEncode(sum[:])
	}
	return compactJWS(header, claims, k.private, k.alg)
}

// nonceFor is the latest DPoP-Nonce the server at rawURL's origin gave.
func (rp *RelyingParty) nonceFor(rawURL string) string {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	return rp.nonces[originOf(rawURL)]
}

// rememberNonce keeps the DPoP-Nonce a response carried, per server origin.
func (rp *RelyingParty) rememberNonce(rawURL string, header http.Header) {
	if header == nil {
		return
	}
	nonce := strings.TrimSpace(header.Get("DPoP-Nonce"))
	if nonce == "" {
		return
	}
	rp.mu.Lock()
	rp.nonces[originOf(rawURL)] = nonce
	rp.mu.Unlock()
}

// asksForDPoPNonce is a resource server's 401 with
// WWW-Authenticate: DPoP error="use_dpop_nonce".
func asksForDPoPNonce(header http.Header) bool {
	for _, value := range header.Values("WWW-Authenticate") {
		lowered := strings.ToLower(value)
		if strings.HasPrefix(strings.TrimSpace(lowered), "dpop") && strings.Contains(lowered, `error="use_dpop_nonce"`) {
			return true
		}
	}
	return false
}

// DPoPEnabled reports whether this client sends DPoP proofs.
func (rp *RelyingParty) DPoPEnabled() bool { return rp.dpop != nil }

// DPoPThumbprint is the RFC 7638 thumbprint of the DPoP key (dpop_jkt), or "".
func (rp *RelyingParty) DPoPThumbprint() string {
	if rp.dpop == nil {
		return ""
	}
	return rp.dpop.jkt
}

// ResourceRequest calls a protected resource with an access token. A token
// whose type is DPoP is sent as "DPoP <token>" with a proof carrying ath, and
// a 401 asking for a DPoP nonce is retried once with the nonce the response
// gave. Any other token is sent as a Bearer token.
func (rp *RelyingParty) ResourceRequest(method, rawURL, accessToken, tokenType string, headers map[string]string, body *string) (status int, contentType string, responseBody string, err error) {
	answer, err := rp.resourceSend(method, rawURL, accessToken, tokenType, headers, body, rp.TLS(), "protocol")
	if err != nil {
		return 0, "", "", err
	}
	return answer.Status, answer.ContentType, answer.Body, nil
}

func (rp *RelyingParty) resourceSend(method, rawURL, accessToken, tokenType string, headers map[string]string, body *string, tlsOpt map[string]string, code string) (httpAnswer, error) {
	bound := strings.EqualFold(tokenType, "DPoP")
	if bound && rp.dpop == nil {
		return httpAnswer{}, errCode(code, "the access token is DPoP-bound, and this client has no DPoP key")
	}
	for attempt := 0; ; attempt++ {
		sent := map[string]string{}
		for k, v := range headers {
			sent[k] = v
		}
		if bound {
			proof, err := rp.dpop.proof(method, rawURL, rp.nonceFor(rawURL), accessToken)
			if err != nil {
				return httpAnswer{}, err
			}
			sent["authorization"] = "DPoP " + accessToken
			sent["dpop"] = proof
		} else {
			sent["authorization"] = "Bearer " + accessToken
		}
		answer, err := send(rawURL, method, sent, body, tlsOpt, code)
		if err != nil {
			return httpAnswer{}, err
		}
		if bound {
			rp.rememberNonce(rawURL, answer.Header)
			if attempt == 0 && answer.Status == 401 && asksForDPoPNonce(answer.Header) && answer.Header.Get("DPoP-Nonce") != "" {
				continue
			}
		}
		return answer, nil
	}
}

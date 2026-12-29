// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

var authMethods = []string{"client_secret_basic", "client_secret_post", "private_key_jwt"}

func readPath(path, baseDir, what string) (string, error) {
	full := path
	if !filepath.IsAbs(path) {
		full = filepath.Join(baseDir, path)
	}
	raw, err := os.ReadFile(full)
	if err != nil {
		return "", errCause("config", "could not read "+what+" at "+full+": "+err.Error(), err)
	}
	return strings.TrimSpace(string(raw)), nil
}

func secretValue(raw, baseDir, what string) (string, error) {
	if strings.HasPrefix(raw, "env:") {
		name := raw[4:]
		value := os.Getenv(name)
		if value == "" {
			return "", fmtErr("config", "%s reads %s, and that variable is empty", what, name)
		}
		return value, nil
	}
	if strings.HasPrefix(raw, "file:") {
		return readPath(raw[5:], baseDir, what)
	}
	return raw, nil
}

func keyValue(raw, baseDir, what string) (string, error) {
	if strings.HasPrefix(raw, "env:") || strings.HasPrefix(raw, "file:") || strings.Contains(raw, "-----BEGIN") || strings.HasPrefix(strings.TrimSpace(raw), "{") {
		return secretValue(raw, baseDir, what)
	}
	return readPath(raw, baseDir, what)
}

func readTrust(raw any, baseDir string) (string, bool) {
	if raw == nil {
		return "", false
	}
	value := strings.TrimSpace(sprint(raw))
	if value == "" {
		return "", false
	}
	if strings.Contains(value, "-----BEGIN") {
		return value, true
	}
	if strings.HasPrefix(value, "env:") {
		got := os.Getenv(value[4:])
		if got == "" {
			return "", false
		}
		return got, true
	}
	path := value
	if strings.HasPrefix(value, "file:") {
		path = value[5:]
	}
	if path == "" {
		return "", false
	}
	full := path
	if !filepath.IsAbs(path) {
		full = filepath.Join(baseDir, path)
	}
	body, err := os.ReadFile(full)
	if err != nil {
		return "", false
	}
	return string(body), true
}

func signalsOn(value any, present bool) (bool, error) {
	if !present || value == nil || isExactTrue(value) {
		if present && value != nil && !isExactTrue(value) {
			if _, ok := value.(bool); !ok {
				return false, errCode("config", "signals must be true or false")
			}
		}
		if b, ok := value.(bool); ok && !b {
			return false, nil
		}
		return true, nil
	}
	if b, ok := value.(bool); ok {
		return b, nil
	}
	return false, errCode("config", "signals must be true or false")
}

func isLoopback(hostname string) bool {
	return hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1" || hostname == "[::1]"
}

// checkRedirect is the redirect-URI rule: https, or http on a loopback host
// (localhost, 127.0.0.1, [::1]). allowInsecure does not widen it.
func checkRedirect(value, name string) (string, error) {
	parts, err := url.Parse(value)
	if err != nil || (parts.Scheme != "http" && parts.Scheme != "https") || parts.Hostname() == "" {
		return "", fmtErr("config", "%s is not a URL: %s", name, value)
	}
	if parts.Fragment != "" {
		return "", fmtErr("config", "%s must not carry a fragment: %s", name, value)
	}
	if parts.Scheme == "https" {
		return value, nil
	}
	if isLoopback(parts.Hostname()) {
		return value, nil
	}
	return "", fmtErr("config", "%s must use https, or http on a loopback host (localhost, 127.0.0.1, [::1]): %s", name, value)
}

// applySettings fills the defaults and checks the settings that FromFile,
// ResolveConfig and Create share, in place. It is idempotent, so a
// configuration ResolveConfig already returned passes through Create
// unchanged, and one written by hand gets the same defaults and rules.
func applySettings(cfg map[string]any) error {
	clientID := strings.TrimSpace(firstString(cfg, "clientId", "client_id"))
	if clientID == "" {
		return errCode("config", "client_id is required")
	}
	cfg["clientId"] = clientID
	delete(cfg, "client_id")
	method := sprint(cfg["tokenEndpointAuthMethod"])
	if method == "" {
		method = "client_secret_basic"
	}
	if method == "none" {
		return errCode("config", `tokenEndpointAuthMethod "none" is a public client; this library authenticates a confidential client`)
	}
	if !containsString(authMethods, method) {
		return fmtErr("config", "tokenEndpointAuthMethod must be %s, not %s", strings.Join(authMethods, ", "), method)
	}
	cfg["tokenEndpointAuthMethod"] = method
	redirectURI := strings.TrimSpace(firstString(cfg, "redirectUri", "redirect_uri"))
	if redirectURI == "" {
		return errCode("config", "redirectUri is required")
	}
	checked, err := checkRedirect(redirectURI, "redirectUri")
	if err != nil {
		return err
	}
	cfg["redirectUri"] = checked
	delete(cfg, "redirect_uri")
	if post := strings.TrimSpace(firstString(cfg, "postLogoutRedirectUri", "post_logout_redirect_uri")); post != "" {
		checked, err := checkRedirect(post, "postLogoutRedirectUri")
		if err != nil {
			return err
		}
		cfg["postLogoutRedirectUri"] = checked
	}
	delete(cfg, "post_logout_redirect_uri")
	if strings.TrimSpace(sprint(cfg["scopes"])) == "" {
		scopes := strings.TrimSpace(DefaultScopes)
		if cfg["signals"] == false {
			var kept []string
			for _, part := range strings.Fields(scopes) {
				if part != "ssf.read" && part != "ssf.manage" {
					kept = append(kept, part)
				}
			}
			scopes = strings.Join(kept, " ")
		}
		cfg["scopes"] = scopes
	}
	if !containsString(strings.Fields(sprint(cfg["scopes"])), "openid") {
		return errCode("config", "scopes must include openid")
	}
	for _, name := range []string{"par", "dpop"} {
		mode := "auto"
		if v, ok := cfg[name]; ok && v != nil && sprint(v) != "" {
			mode = sprint(v)
		}
		if mode != "auto" && mode != "always" && mode != "never" {
			return fmtErr("config", "%s must be auto, always, or never", name)
		}
		cfg[name] = mode
	}
	if text := strings.TrimSpace(sprint(cfg["dpopKey"])); text != "" {
		cfg["dpopKey"] = text
	} else {
		delete(cfg, "dpopKey")
	}
	tolerance, err := numberSetting(cfg, "clockToleranceSec", 30, true)
	if err != nil {
		return err
	}
	cfg["clockToleranceSec"] = tolerance
	age, err := numberSetting(cfg, "maxIdTokenAgeSec", 600, false)
	if err != nil {
		return err
	}
	cfg["maxIdTokenAgeSec"] = age
	// The session cache's lifetimes, checked when an entry is read; 0 turns
	// that one off (docs/token-cache.md).
	idle, err := numberSetting(cfg, "sessionIdleTimeoutSec", DefaultSessionIdleTimeoutSec, true)
	if err != nil {
		return err
	}
	cfg["sessionIdleTimeoutSec"] = idle
	absolute, err := numberSetting(cfg, "sessionAbsoluteLifetimeSec", DefaultSessionAbsoluteLifetimeSec, true)
	if err != nil {
		return err
	}
	cfg["sessionAbsoluteLifetimeSec"] = absolute
	if v, ok := cfg["idTokenSigningAlgs"]; ok && v != nil {
		var list []string
		if text, isText := v.(string); isText {
			list = strings.Fields(strings.ReplaceAll(text, ",", " "))
		} else if items, isList := asStringList(v); isList {
			for _, item := range items {
				if item = strings.TrimSpace(item); item != "" {
					list = append(list, item)
				}
			}
		} else {
			return errCode("config", "idTokenSigningAlgs must be a list of JWS algorithm names")
		}
		if len(list) == 0 {
			return errCode("config", "idTokenSigningAlgs must name at least one algorithm")
		}
		for _, alg := range list {
			if strings.EqualFold(alg, "none") {
				return errCode("config", `idTokenSigningAlgs must not name "none"; an unsigned ID token is never accepted`)
			}
			if _, known := algSpecs[alg]; !known {
				return fmtErr("config", "idTokenSigningAlgs names %s, which this client cannot verify", alg)
			}
		}
		cfg["idTokenSigningAlgs"] = list
	} else {
		cfg["idTokenSigningAlgs"] = append([]string(nil), DefaultIDTokenSigningAlgs...)
	}
	if pinned := sprint(cfg["idTokenSignedResponseAlg"]); pinned != "" {
		if strings.EqualFold(pinned, "none") {
			return errCode("config", `idTokenSignedResponseAlg must not be "none"; an unsigned ID token is never accepted`)
		}
		if _, known := algSpecs[pinned]; !known {
			return fmtErr("config", "idTokenSignedResponseAlg is %s, which this client cannot verify", pinned)
		}
	} else {
		delete(cfg, "idTokenSignedResponseAlg")
	}
	if v, ok := cfg["requireIdTokenTypAndAtHash"]; !ok || v == nil {
		cfg["requireIdTokenTypAndAtHash"] = true
	} else if _, isBool := v.(bool); !isBool {
		return errCode("config", "requireIdTokenTypAndAtHash must be true or false")
	}
	if v, ok := cfg["acrValues"]; ok && v != nil {
		var values []string
		if items, isList := asStringList(v); isList {
			for _, item := range items {
				values = append(values, strings.Fields(item)...)
			}
		} else {
			values = strings.Fields(sprint(v))
		}
		if len(values) == 0 {
			delete(cfg, "acrValues")
		} else {
			cfg["acrValues"] = strings.Join(values, " ")
		}
	}
	if v, ok := cfg["pep"]; ok && v != nil {
		if _, isMap := asMap(v); !isMap {
			return errCode("config", "pep must be an object")
		}
	}
	if doc, ok := asMap(cfg["ssf"]); ok {
		if v, present := doc["addSubjects"]; present {
			if _, isBool := v.(bool); !isBool {
				return errCode("config", "ssf.addSubjects must be true or false")
			}
		}
	}
	return nil
}

// numberSetting reads a number of seconds. zeroOK allows 0.
func numberSetting(cfg map[string]any, name string, fallback float64, zeroOK bool) (float64, error) {
	v, ok := cfg[name]
	if !ok || v == nil {
		return fallback, nil
	}
	n, isNumber := asFloat(v)
	if !isNumber || n < 0 || (n == 0 && !zeroOK) {
		if zeroOK {
			return 0, fmtErr("config", "%s must be a number of seconds, 0 or more", name)
		}
		return 0, fmtErr("config", "%s must be a number of seconds, more than 0", name)
	}
	return n, nil
}

// ResolveConfig reads a configuration object and fills the defaults.
// baseDir is where relative paths start.
// signals is omitted when CAEP and RISC are on, and present as false when they are off.
func ResolveConfig(raw map[string]any, baseDir string) (map[string]any, error) {
	if raw == nil {
		return nil, errCode("config", "the configuration must be a JSON object")
	}
	clientID := strings.TrimSpace(firstString(raw, "clientId", "client_id"))
	if clientID == "" {
		return nil, errCode("config", "client_id is required")
	}
	method := sprint(raw["tokenEndpointAuthMethod"])
	if method == "" {
		method = "client_secret_basic"
	}
	if method == "none" {
		return nil, errCode("config", `tokenEndpointAuthMethod "none" is a public client; this library authenticates a confidential client`)
	}
	if !containsString(authMethods, method) {
		return nil, fmtErr("config", "tokenEndpointAuthMethod must be %s, not %s", strings.Join(authMethods, ", "), method)
	}
	redirectURI := strings.TrimSpace(firstString(raw, "redirectUri", "redirect_uri"))
	if redirectURI == "" {
		return nil, errCode("config", "redirectUri is required")
	}
	allowInsecure := isExactTrue(raw["allowInsecure"])
	_, signalsPresent := raw["signals"]
	signals, err := signalsOn(raw["signals"], signalsPresent)
	if err != nil {
		return nil, err
	}
	var scopes string
	if v, ok := raw["scopes"]; !ok || v == nil {
		scopes = strings.TrimSpace(DefaultScopes)
	} else if list, ok := asStringList(v); ok {
		var parts []string
		for _, item := range list {
			item = strings.TrimSpace(item)
			if item != "" {
				parts = append(parts, item)
			}
		}
		scopes = strings.Join(parts, " ")
	} else {
		scopes = strings.TrimSpace(sprint(v))
	}
	if !signals {
		var kept []string
		for _, part := range strings.Fields(scopes) {
			if part != "ssf.read" && part != "ssf.manage" {
				kept = append(kept, part)
			}
		}
		scopes = strings.Join(kept, " ")
	}
	if !containsString(strings.Fields(scopes), "openid") {
		return nil, errCode("config", "scopes must include openid")
	}
	issuer := ""
	if v, ok := raw["issuer"]; ok && v != nil && strings.TrimSpace(sprint(v)) != "" {
		issuer = strings.TrimSpace(sprint(v))
	}
	metadataURL := ""
	if v, ok := raw["metadataUrl"]; ok && v != nil && strings.TrimSpace(sprint(v)) != "" {
		metadataURL = strings.TrimSpace(sprint(v))
	}
	if metadataURL != "" {
		fromURL, err := IssuerFromMetadataURL(metadataURL)
		if err != nil {
			return nil, err
		}
		if issuer != "" && issuer != fromURL {
			return nil, fmtErr("config", "issuer %s is not the issuer of %s (%s)", issuer, metadataURL, fromURL)
		}
		issuer = fromURL
	}
	var metadata map[string]any
	if v, ok := raw["metadataFile"]; ok && v != nil && sprint(v) != "" {
		full := sprint(v)
		if !filepath.IsAbs(full) {
			full = filepath.Join(baseDir, full)
		}
		body, err := os.ReadFile(full)
		if err != nil {
			return nil, errCause("config", "could not read metadata at "+full+": "+err.Error(), err)
		}
		parsed, err := decodeLoose(body)
		if err != nil {
			return nil, errCause("config", "could not read metadata at "+full+": "+err.Error(), err)
		}
		doc, ok := asMap(parsed)
		if !ok {
			return nil, errCause("config", "could not read metadata at "+full+": not an object", errCode("config", "not an object"))
		}
		metadata, err = ValidateProviderMetadata(doc, issuer)
		if err != nil {
			return nil, err
		}
		issuer = sprint(metadata["issuer"])
	}
	if metadataURL == "" && metadata == nil {
		return nil, errCode("config", "metadataUrl or metadataFile is required")
	}
	needsSecret := method != "private_key_jwt"
	clientSecret := ""
	if v, ok := raw["clientSecret"]; ok && v != nil && sprint(v) != "" {
		clientSecret, err = secretValue(sprint(v), baseDir, "the client secret")
		if err != nil {
			return nil, err
		}
	}
	if needsSecret && clientSecret == "" {
		return nil, fmtErr("config", "%s needs clientSecret", method)
	}
	privateKey := ""
	if v, ok := raw["privateKey"]; ok && v != nil && keyText(v) != "" {
		privateKey, err = keyValue(keyText(v), baseDir, "the private key")
		if err != nil {
			return nil, err
		}
	}
	if method == "private_key_jwt" && privateKey == "" {
		return nil, errCode("config", "private_key_jwt needs privateKey")
	}
	tlsCA, hasCA := readTrust(raw["tlsCa"], baseDir)
	post := strings.TrimSpace(firstString(raw, "postLogoutRedirectUri", "post_logout_redirect_uri"))
	var addSubjects any
	addSubjectsSet := false
	if doc, ok := asMap(raw["ssf"]); ok {
		if v, present := doc["addSubjects"]; present {
			b, isBool := v.(bool)
			if !isBool {
				return nil, errCode("config", "ssf.addSubjects must be true or false")
			}
			addSubjects = b
			addSubjectsSet = true
		}
	}
	var ssf map[string]any
	if signals {
		if doc, ok := asMap(raw["ssf"]); ok && doc["transmitter"] != nil && strings.TrimSpace(sprint(doc["transmitter"])) != "" {
			transmitter := strings.TrimRight(strings.TrimSpace(sprint(doc["transmitter"])), "/")
			if !strings.HasPrefix(transmitter, "http://") && !strings.HasPrefix(transmitter, "https://") {
				return nil, errCode("config", "ssf.transmitter must be an http(s) URL")
			}
			ssf = map[string]any{"transmitter": transmitter}
			if truthy(doc["pollIntervalMs"]) {
				ssf["pollIntervalMs"] = doc["pollIntervalMs"]
			}
			if addSubjectsSet {
				ssf["addSubjects"] = addSubjects
			}
		}
	}
	out := map[string]any{}
	if issuer != "" {
		out["issuer"] = issuer
	}
	if metadataURL != "" {
		out["metadataUrl"] = metadataURL
	}
	if metadata != nil {
		out["metadata"] = metadata
	}
	out["clientId"] = clientID
	if clientSecret != "" {
		out["clientSecret"] = clientSecret
	}
	if privateKey != "" {
		out["privateKeyPem"] = privateKey
	}
	// No privateKeyAlg: the key decides (RS256 for an RSA key).
	if v, ok := raw["privateKeyAlg"]; ok && v != nil && sprint(v) != "" {
		out["privateKeyAlg"] = v
	}
	out["tokenEndpointAuthMethod"] = method
	out["redirectUri"] = redirectURI
	if post != "" {
		out["postLogoutRedirectUri"] = post
	}
	out["scopes"] = scopes
	for _, key := range []string{"idTokenSignedResponseAlg", "par", "dpop", "dpopAlg", "privateKeyKid", "allowCbcJwe", "idTokenEncryptedResponseAlg", "idTokenEncryptedResponseEnc", "userinfoEncryptedResponseAlg", "userinfoEncryptedResponseEnc", "clockToleranceSec", "maxIdTokenAgeSec", "sessionIdleTimeoutSec", "sessionAbsoluteLifetimeSec", "idTokenSigningAlgs", "requireIdTokenTypAndAtHash", "acrValues"} {
		if v, ok := raw[key]; ok && v != nil {
			out[key] = v
		}
	}
	if v, ok := raw["encryptionKeys"]; ok && v != nil {
		keys, err := encryptionKeysValue(v, baseDir)
		if err != nil {
			return nil, err
		}
		out["encryptionKeys"] = keys
	}
	if v, ok := raw["dpopKey"]; ok && v != nil && strings.TrimSpace(keyText(v)) != "" {
		pemText, err := keyValue(strings.TrimSpace(keyText(v)), baseDir, "the DPoP key")
		if err != nil {
			return nil, err
		}
		out["dpopKey"] = pemText
	}
	out["allowInsecure"] = allowInsecure
	if hasCA {
		out["tlsCa"] = tlsCA
	}
	if !signals {
		out["signals"] = false
	}
	if ssf != nil {
		out["ssf"] = ssf
	}
	if v, ok := raw["pep"]; ok && v != nil {
		section, isMap := asMap(v)
		if !isMap {
			return nil, errCode("config", "pep must be an object")
		}
		copied := make(map[string]any, len(section))
		for key, item := range section {
			copied[key] = item
		}
		out["pep"] = copied
	}
	if err := applySettings(out); err != nil {
		return nil, err
	}
	return out, nil
}

func firstString(raw map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := raw[key]; ok && v != nil {
			return sprint(v)
		}
	}
	return ""
}

// ReadConfigFile reads a configuration file. Relative paths start in the file's directory.
func ReadConfigFile(path string) (map[string]any, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, errCause("config", "could not read "+path+": "+err.Error(), err)
	}
	parsed, err := decodeLoose(body)
	if err != nil {
		return nil, errCause("config", "could not read "+path+": "+err.Error(), err)
	}
	doc, ok := asMap(parsed)
	if !ok {
		return nil, errCode("config", "the configuration must be a JSON object")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	return ResolveConfig(doc, filepath.Dir(abs))
}

func FromFile(path string) (*RelyingParty, error) {
	cfg, err := ReadConfigFile(path)
	if err != nil {
		return nil, err
	}
	return Create(cfg)
}

// keyText is a key setting as text: a string, or a JWK given as a JSON object.
func keyText(v any) string {
	if m, ok := v.(map[string]any); ok {
		raw, err := json.Marshal(m)
		if err != nil {
			return ""
		}
		return string(raw)
	}
	return sprint(v)
}

// encryptionKeysValue reads encryptionKeys: a JWK Set or a list of private
// JWKs, inline, or a string naming one (file:, env:, a path).
func encryptionKeysValue(v any, baseDir string) ([]any, error) {
	var doc any = v
	if text, ok := v.(string); ok {
		value := strings.TrimSpace(text)
		if !strings.HasPrefix(value, "{") && !strings.HasPrefix(value, "[") {
			loaded, err := keyValue(value, baseDir, "encryptionKeys")
			if err != nil {
				return nil, err
			}
			value = loaded
		}
		if err := json.Unmarshal([]byte(value), &doc); err != nil {
			return nil, errCause("config", "encryptionKeys is not a JWK Set", err)
		}
	}
	if set, ok := doc.(map[string]any); ok {
		doc = set["keys"]
	}
	list, ok := doc.([]any)
	if !ok {
		return nil, errCode("config", "encryptionKeys must be a JWK Set or a list of private JWKs")
	}
	return list, nil
}

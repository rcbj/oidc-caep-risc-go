// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package oidc

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/rcbj/iya-pep-go"
)

// This library holds no Shared Signals TLS client key, so a PEP assertion
// key is compared only with the relying-party key and the DPoP key.

const (
	ownKeyMessage  = "pep.assertionKey is the private_key_jwt key; the PEP needs a key of its own"
	dpopKeyMessage = "pep.assertionKey is the DPoP key; the PEP needs a key of its own"
)

// Pep is the embedded remote PEP, or nil when the configuration has no pep section.
func (rp *RelyingParty) Pep() *pep.Pep {
	if rp == nil {
		return nil
	}
	return rp.embedded
}

// Close stops the embedded PEP. A client with no pep section has nothing to stop.
func (rp *RelyingParty) Close() {
	if rp == nil || rp.embedded == nil {
		return
	}
	rp.embedded.Close()
}

// Decide asks the embedded PEP. No pep section is Unavailable, never a Permit
// and never an error. A missing sign-in is a Deny and the PDP is not asked.
func (rp *RelyingParty) Decide(login *Login, access pep.Access, userinfo map[string]any) pep.Decision {
	if rp == nil || rp.embedded == nil {
		return pep.Unavailable("no pep section is configured")
	}
	if login == nil {
		return pep.Deny("no signed-in session")
	}
	return rp.embedded.Decide(subjectWithUserinfo(login, userinfo), access)
}

// DecideSession asks the PEP about the sign-in kept for sessionID.
// A store error is Unavailable. A session that is gone is a Deny.
func (rp *RelyingParty) DecideSession(sessionID string, access pep.Access) pep.Decision {
	if rp == nil || rp.embedded == nil {
		return pep.Unavailable("no pep section is configured")
	}
	login, err := rp.Session(sessionID)
	if err != nil {
		return pep.Unavailable(err.Error())
	}
	if login == nil {
		return pep.Deny("no signed-in session")
	}
	return rp.Decide(login, access, nil)
}

func buildEmbedded(config, metadata map[string]any, dpop *dpopKey) (*pep.Pep, error) {
	raw, present := config["pep"]
	if !present || raw == nil {
		return nil, nil
	}
	section, ok := asMap(raw)
	if !ok {
		return nil, errCode("config", "pep must be an object")
	}
	given := make(map[string]any, len(section)+2)
	for key, value := range section {
		given[key] = value
	}
	if _, named := given["signals"]; !named {
		given["signals"] = config["signals"] != false
	}
	if _, named := given["tlsCa"]; !named {
		if tls, isText := config["tlsCa"].(string); isText && strings.Contains(tls, "-----BEGIN") {
			given["tlsCa"] = tls
		}
	}
	issuer := ""
	if metadata != nil {
		issuer = strings.TrimSpace(sprint(metadata["issuer"]))
	}
	if issuer == "" {
		issuer = strings.TrimSpace(sprint(config["issuer"]))
	}
	obj, err := pepSectionObject(given)
	if err != nil {
		return nil, err
	}
	pepConfig, err := (*pep.PepConfig)(nil).FromJSON(obj, issuer, sprint(config["clientId"]))
	if err != nil {
		return nil, pepFailure(err)
	}
	embedded, err := pep.Create(pepConfig)
	if err != nil {
		return nil, pepFailure(err)
	}
	if err := refuseSharedKey(embedded, sprint(config["privateKeyPem"]), dpop); err != nil {
		embedded.Close()
		return nil, err
	}
	return embedded, nil
}

func pepSectionObject(section map[string]any) (*pep.Object, error) {
	raw, err := json.Marshal(section)
	if err != nil {
		return nil, errCause("config", "pep must be an object", err)
	}
	obj, ok := pep.ParseObject(string(raw))
	if !ok || obj == nil {
		return nil, errCode("config", "pep must be an object")
	}
	return obj, nil
}

func pepFailure(err error) error {
	var pe *pep.PepException
	if errors.As(err, &pe) {
		return errCause("config", pe.Detail(), err)
	}
	return errCause("config", err.Error(), err)
}

func refuseSharedKey(embedded *pep.Pep, privatePEM string, dpop *dpopKey) error {
	if embedded == nil {
		return nil
	}
	thumb := embedded.KeyThumbprint()
	if thumb == "" {
		return nil
	}
	if strings.TrimSpace(privatePEM) != "" {
		if own, ok := pep.PEMThumbprint(privatePEM); ok && own == thumb {
			return errCode("config", ownKeyMessage)
		}
	}
	if dpop != nil && dpop.pem != "" {
		if own, ok := pep.PEMThumbprint(dpop.pem); ok && own == thumb {
			return errCode("config", dpopKeyMessage)
		}
	}
	return nil
}

func subjectWithUserinfo(login *Login, userinfo map[string]any) pep.Subject {
	return pep.Subject{}.User(subjectID(login), propertiesOf(login, userinfo))
}

func subjectID(login *Login) string {
	if login == nil {
		return ""
	}
	if login.Claims != nil {
		if username, ok := login.Claims["username"].(string); ok && username != "" {
			return username
		}
	}
	if login.PreferredUsername != "" {
		return login.PreferredUsername
	}
	return login.Subject
}

func propertiesOf(login *Login, userinfo map[string]any) *pep.Object {
	props := map[string]any{}
	if login != nil {
		for key, value := range login.Claims {
			props[key] = value
		}
	}
	for key, value := range userinfo {
		props[key] = value
	}
	raw, err := json.Marshal(props)
	if err != nil {
		return pep.NewObject()
	}
	obj, ok := pep.ParseObject(string(raw))
	if !ok || obj == nil {
		return pep.NewObject()
	}
	return obj
}

func wantsEvents(rp *RelyingParty) bool {
	if rp == nil || rp.embedded == nil {
		return false
	}
	cfg := rp.embedded.Config()
	if cfg == nil {
		return false
	}
	return cfg.Mode == pep.ModeLocal || cfg.PermitCacheMS > 0
}

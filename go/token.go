package idpkit

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

// leeway: clocks differ.
const leeway = time.Minute

// algorithms has no HMAC: such a token would be checked with our own secret, so
// it proves nothing about who made it.
var algorithms = []jose.SignatureAlgorithm{
	jose.ES256, jose.ES384, jose.EdDSA,
	jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512,
}

// token is an ID token that nobody has checked yet.
type token struct{ signed *jose.JSONWebSignature }

func parse(raw string) (*token, error) {
	signed, err := jose.ParseSigned(raw, algorithms)
	if err != nil {
		return nil, refuse(Invalid, "the ID token: %v", err)
	}
	if len(signed.Signatures) != 1 {
		return nil, refuse(Invalid, "the ID token has %d signatures", len(signed.Signatures))
	}
	return &token{signed}, nil
}

// fitting are the keys that may have signed it.
func (t *token) fitting(keys []jose.JSONWebKey) []jose.JSONWebKey {
	h := t.signed.Signatures[0].Protected
	var fit []jose.JSONWebKey
	for _, k := range keys {
		if k.Use != "enc" && k.IsPublic() && (h.KeyID == "" || k.KeyID == h.KeyID) && (k.Algorithm == "" || k.Algorithm == h.Algorithm) {
			fit = append(fit, k)
		}
	}
	return fit
}

// spellings of the issuer in its tokens: Google leaves out the scheme in some,
// and says so.
func spellings(issuer string) []string {
	if issuer == "https://accounts.google.com" {
		return []string{issuer, "accounts.google.com"}
	}
	return []string{issuer}
}

// read returns the person the token names, if it is valid (OpenID Connect Core
// 1.0, 3.1.3.7).
func (t *token) read(keys []jose.JSONWebKey, issuer, clientID, nonce string, now time.Time) (Person, error) {
	invalid := func(format string, args ...any) (Person, error) {
		return Person{}, refuse(Invalid, "the ID token: "+format, args...)
	}
	var payload []byte
	for _, k := range keys {
		if b, err := t.signed.Verify(k); err == nil {
			payload = b
			break
		}
	}
	if payload == nil {
		return invalid("signed with none of the provider's keys")
	}
	// Not into a struct: encoding/json would take "EMAIL" for "email".
	var c map[string]any
	if err := json.Unmarshal(payload, &c); err != nil {
		return invalid("%v", err)
	}
	text := func(name string) string { s, _ := c[name].(string); return s }
	at := func(name string) time.Time { n, _ := c[name].(float64); return time.Unix(int64(n), 0) }
	audience, many := c["aud"].([]any)
	if !many {
		audience = []any{c["aud"]}
	}
	switch {
	case !slices.Contains(spellings(issuer), text("iss")):
		return invalid("made by %q", web.Clean(text("iss")))
	case !slices.Contains(audience, any(clientID)):
		return invalid("made for another program")
	case (len(audience) > 1 || c["azp"] != nil) && text("azp") != clientID:
		return invalid("made for %q", web.Clean(text("azp")))
	case now.After(at("exp").Add(leeway)):
		return invalid("expired")
	case now.Add(leeway).Before(at("nbf")):
		return invalid("not valid yet")
	case nonce == "" || text("nonce") != nonce:
		return invalid("made for another sign-in")
	case text("sub") == "":
		return invalid("it names nobody")
	}
	who := Person{Issuer: issuer, Subject: text("sub"), Name: web.Clean(text("name"))}
	since, _ := c["auth_time"].(float64)
	who.SignedIn = SignedIn{At: int64(since), Strength: web.Clean(text("acr"))}
	if who.Name == "" {
		who.Name = web.Clean(text("preferred_username"))
	}
	if c["email_verified"] == true {
		who.Email = text("email")
	}
	return who, nil
}

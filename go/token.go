package idpkit

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

// leeway: clocks differ.
const leeway = time.Minute

// token is an ID token that nobody has checked yet.
type token struct{ signed *jose.JSONWebSignature }

func parse(raw string) (*token, error) {
	signed, err := jose.ParseSigned(raw, web.Algorithms)
	if err != nil {
		return nil, refuse(Invalid, "the ID token: %v", err)
	}
	if len(signed.Signatures) != 1 {
		return nil, refuse(Invalid, "the ID token has %d signatures", len(signed.Signatures))
	}
	return &token{signed}, nil
}

func (t *token) header() jose.Header { return t.signed.Signatures[0].Protected }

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
func (t *token) read(keys []jose.JSONWebKey, issuer, clientID string, trip Trip, now time.Time) (Person, error) {
	invalid := func(format string, args ...any) (Person, error) {
		return Person{}, refuse(Invalid, "the ID token: "+format, args...)
	}
	// Whoever signs both may use one key for both.
	if strings.HasSuffix(strings.ToLower(web.Typ(t.header())), "secevent+jwt") {
		return invalid("it tells of an event, and signs nobody in")
	}
	payload, signed := web.Verified(t.signed, keys)
	if !signed {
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
	case trip.Nonce == "" || text("nonce") != trip.Nonce:
		return invalid("made for another sign-in")
	case text("sub") == "":
		return invalid("it names nobody")
	}
	// Whoever said yes to something has not just signed in, and the other way
	// round.
	switch c["idp_purpose"].(type) {
	case nil, string:
		if text("idp_purpose") != string(trip.Purpose) {
			return invalid("its purpose is %q, and should be %q", web.Clean(text("idp_purpose")), trip.Purpose)
		}
	default:
		return invalid("its purpose is no text")
	}
	who := Person{
		Issuer: issuer, Subject: text("sub"), Name: web.Clean(text("name")), Username: web.Clean(text("preferred_username")),
		Language: web.Clean(text("locale")), Session: text("sid"), Purpose: trip.Purpose,
	}
	with, _ := c["amr"].([]any)
	for _, one := range with {
		if s, ok := one.(string); ok {
			who.With = append(who.With, web.Clean(s))
		}
	}
	since, _ := c["auth_time"].(float64)
	who.SignedIn = SignedIn{At: int64(since), Strength: web.Clean(text("acr"))}
	if who.Name == "" {
		who.Name = who.Username
	}
	if c["email_verified"] == true {
		who.Email = text("email")
	}
	return who, nil
}

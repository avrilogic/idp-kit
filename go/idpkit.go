// Package idpkit signs people in, and up, with an OpenID Connect provider:
// authorization code flow with PKCE, state and nonce.
//
// The kit says who came back and decides nothing else. Accounts, sessions,
// cookies, pages and the database are the service's.
//
//	provider, err := idpkit.New(idpkit.Settings{
//		Issuer:       "https://id.example",
//		ClientID:     "my-service",
//		ClientSecret: idpkit.Secret(fromAFile),
//		Redirect:     "https://my-service.example/auth/idp/callback",
//	})
//
//	address, trip, err := provider.Begin(ctx, idpkit.SignIn)
//	// Keep trip on this side, under a random cookie of this browser, for a
//	// quarter of an hour, and send the browser to address.
//
//	// Later, in the callback: take the trip that belongs to the cookie, once.
//	person, err := provider.Finish(ctx, trip, r.URL.RawQuery)
//	// person.Issuer and person.Subject together are the person. The address is
//	// not: it can be given to somebody else.
package idpkit

import (
	"fmt"
	"log/slog"
	"strings"
	"unicode"
)

// Settings say where the provider is and who the service is there.
type Settings struct {
	// Issuer is the provider's address as it names itself.
	Issuer string
	// ClientID and ClientSecret are the service's name and password there.
	ClientID     string
	ClientSecret Secret
	// Redirect is the service's own address for the way back, as registered
	// there.
	Redirect string
}

// Secret is a text that cannot be printed.
type Secret string

const hidden = "***"

// Format prints nothing of it, whatever the verb.
func (Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(hidden)) }

// LogValue logs nothing of it.
func (Secret) LogValue() slog.Value { return slog.StringValue(hidden) }

// MarshalText writes nothing of it.
func (Secret) MarshalText() ([]byte, error) { return []byte(hidden), nil }

// Wish is what the person wants to do at the provider.
type Wish int

const (
	// SignIn: whoever is signed in there comes straight back.
	SignIn Wish = iota
	// SignUp opens an account there, if there is none yet.
	SignUp
	// Again asks for a new sign-in there, though they may be signed in: before
	// linking.
	Again
)

// Trip is what the service keeps between sending the browser away and its coming
// back. Never in the browser. It can be stored as JSON.
type Trip struct {
	// State returns with the answer.
	State string `json:"state"`
	// Nonce returns inside the ID token.
	Nonce string `json:"nonce"`
	// Verifier proves that whoever redeems the code also began.
	Verifier string `json:"verifier"`
}

// Format prints nothing of it.
func (Trip) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("Trip(" + hidden + ")")) }

// LogValue logs nothing of it.
func (Trip) LogValue() slog.Value { return slog.StringValue(hidden) }

// Person is who came back.
type Person struct {
	// Issuer is the provider; together with Subject the only thing to know a
	// person by.
	Issuer string
	// Subject is the person there. Never changes, never given to anybody else.
	Subject string
	// Email is empty unless the provider says that it is confirmed.
	Email string
	// Name is for showing, and may be empty.
	Name string
}

// Refusal: nobody is signed in. Every error of Begin and Finish is one.
type Refusal struct {
	// Kind is what to tell the person.
	Kind Kind
	// Reason is for the log only: parts of it come from outside.
	Reason string
}

func (r *Refusal) Error() string { return r.Reason }

// Kind is what a page can say about a Refusal.
type Kind string

const (
	// Cancelled: the person turned back at the provider.
	Cancelled Kind = "cancelled"
	// Unavailable: the provider cannot be used at the moment.
	Unavailable Kind = "unavailable"
	// Invalid: the answer does not hold; begin anew.
	Invalid Kind = "invalid"
)

func refuse(kind Kind, format string, args ...any) error {
	return &Refusal{Kind: kind, Reason: fmt.Sprintf(format, args...)}
}

// OwnPath is next if it is a path of this site, else "/": anything else would
// send people from the sign-in to somebody's page.
func OwnPath(next string) string {
	// Browsers drop tabs and line breaks and read \ as /, so "/<tab>/other.site"
	// would leave this site too.
	strange := strings.ContainsFunc(next, func(c rune) bool { return unicode.IsControl(c) || c == '\\' })
	if strange || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || len(next) > 2000 {
		return "/"
	}
	return next
}

// clean makes a foreign text one short line.
func clean(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
	if r := []rune(s); len(r) > 100 {
		s = string(r[:100])
	}
	return s
}

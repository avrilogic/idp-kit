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
	"net/netip"
	"strings"
	"time"
	"unicode"

	"code.jeanavril.com/jean/idp-kit/go/rights"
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
	// Proves: of [Provider.Prove]. Nil: whoever comes back does.
	Proves *Proves `json:"proves,omitempty"`
}

// Proves is who has to come back from a Trip, and what they have to show there.
type Proves struct {
	// Subject is the person at the provider.
	Subject string `json:"subject"`
	// Needed is "again", "second_factor" or "passkey".
	Needed string `json:"needed"`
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
	// Username is what they sign in with there, if the provider says it. It can
	// change hands.
	Username string
	// SignedIn: keep it with the session, the guard asks for it.
	SignedIn SignedIn
	// Session is the name (sid) of the session at the provider that this sign-in
	// belongs to: keep it with the session, the watch asks for it. Empty: the
	// provider does not say.
	Session string
	// With is how they signed in there (amr), such as "pwd" and "otp". Empty: the
	// provider does not say.
	With []string
}

// SignedIn is when and with what somebody signed in at the provider.
type SignedIn struct {
	// At is in seconds since 1970; 0: the provider does not say.
	At int64 `json:"at"`
	// Strength is the acr of the token: at idp "1", "2" or "phr". Empty: the
	// provider does not say.
	Strength string `json:"strength"`
}

// Now is for guard.Check, with the address of whoever asks. The zero one: it is
// not known for sure.
func (s SignedIn) Now(from netip.Addr) rights.Now {
	now := rights.Now{From: from}
	if s.At != 0 {
		ago := time.Now().Unix() - s.At
		now.SignedIn = &ago
	}
	switch s.Strength {
	case "1":
		now.With = rights.Password
	case "2":
		now.With = rights.SecondFactor
	case "phr":
		now.With = rights.Passkey
	}
	return now
}

// Refusal: nobody is signed in. Every error of Begin and Finish is one, and of
// Confirm in package watch.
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
	// SomebodyElse: not who had to prove something. Nothing changes for the
	// session.
	SomebodyElse Kind = "somebody_else"
	// NotEnough: they are who they had to be, but did not sign in as was asked
	// for. They may have to add a passkey or an app there first.
	NotEnough Kind = "not_enough"
	// Unconfirmed: idp has not confirmed the sign-in over the program's own
	// connection. Only the watch says so.
	Unconfirmed Kind = "unconfirmed"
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

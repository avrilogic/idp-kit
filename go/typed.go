package idpkit

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

// Address and password typed in the program's own page, for accounts that idp
// keeps. The contract is specs/003-accounts-from-services/contracts/http.md in
// jean/idp.

// Password is what somebody has typed. It cannot be printed, logged or
// serialized, and is good for one call: then nothing is left of it in here. What
// the HTTP client copied to send it is out of reach.
type Password struct {
	// In somebody's unexported field fmt asks none of the methods below, and
	// follows one pointer with a verb that does not fit. It never follows two.
	typed **[]byte
}

// NewPassword takes it. Bytes are not copied, but wiped where they are. A string
// cannot be wiped: let go of it soon.
func NewPassword[T ~string | ~[]byte](text T) Password {
	typed := []byte(text)
	at := &typed
	return Password{&at}
}

// Format prints nothing of it, whatever the verb.
func (Password) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(hidden)) }

// LogValue logs nothing of it.
func (Password) LogValue() slog.Value { return slog.StringValue(hidden) }

// MarshalText writes nothing of it.
func (Password) MarshalText() ([]byte, error) { return []byte(hidden), nil }

func (p Password) bytes() []byte {
	if p.typed == nil {
		return nil
	}
	return **p.typed
}

func (p Password) wipe() {
	if p.typed != nil {
		clear(**p.typed)
		**p.typed = nil
	}
}

// Typing is what somebody typed on the program's own page to sign in.
type Typing struct {
	Address  string
	Password Password
	// From is the address of their browser, which is needed: idp counts wrong
	// passwords by it. Behind a proxy it is the one that the proxy says.
	From netip.Addr
	// UserAgent is what the browser calls itself, for their list of sign-ins.
	UserAgent string
}

// Typed is what came of it: they are here, or their browser has to go on.
type Typed struct {
	// Trip is for Confirm of package watch, or to keep as after Begin.
	Trip Trip
	// Person has come. Nil: they have not signed in yet, see Address.
	Person *Person
	// Address is where to send the browser, if Person is nil. The page there knows
	// the address that they typed, and then it goes on with Finish.
	Address string
}

// SignInHere signs somebody in who typed address and password in the program, if
// idp keeps the account. Like every sign-in it counts only after Confirm of
// package watch.
//
// Many have to go to idp's own page all the same: whoever has a passkey or an
// app, or administers something anywhere.
//
// The password goes to idp once, and never again by itself. Refusals of its own:
// Wrong, SlowDown, and NotAllowed if passwords cannot be typed here at all.
func (p *Provider) SignInHere(ctx context.Context, t Typing) (Typed, error) {
	defer t.Password.wipe()
	if t.Address == "" || len(t.Password.bytes()) == 0 {
		return Typed{}, refuse(Wrong, "there is no address or no password")
	}
	a, err := p.describe(ctx)
	if err != nil {
		return Typed{}, err
	}
	if err := p.offers(a.Challenge, "does not take passwords from programs"); err != nil {
		return Typed{}, err
	}
	trip, asked := p.packed(Trip{})
	asked.Set("username", t.Address)
	if agent := web.Line(t.UserAgent, 500); agent != "" {
		asked.Set("user_agent", agent)
	}
	answer, err := p.postFrom(ctx, a.Challenge, t.From, asked, a.basic(), web.Typed{Name: "password", Text: t.Password.bytes()})
	if err != nil {
		return Typed{}, err
	}
	said := read(answer)
	switch {
	case answer.Status == http.StatusOK && said.Code != "":
		who, err := p.arrive(ctx, a, trip, said.Code)
		if err != nil {
			return Typed{}, err
		}
		return Typed{Trip: trip, Person: &who}, nil
	case said.elsewhere() && said.Reference != "":
		address, err := p.page(a, url.Values{"request_uri": {said.Reference}})
		if err != nil {
			return Typed{}, err
		}
		return Typed{Trip: trip, Address: address}, nil
	}
	return Typed{}, said.refusal(map[string]Kind{"access_denied": Wrong})
}

// Change is what somebody typed to change the password of their account at idp.
type Change struct {
	// Session is the Person.Session of the session in which they do it. It is the
	// only one that goes on after that.
	Session string
	Current Password
	New     Password
	// From is the address of their browser, as in Typing.
	From netip.Addr
}

// ChangePassword changes it at idp. Every other session of the account ends,
// everywhere.
//
// If there is an address, nothing is changed: this account does it at idp, so
// lead them there.
//
// Refusals of its own: Wrong if the current one is, Weak if the new one is not
// good enough, NoSession, SlowDown and NotAllowed. After Unavailable nobody knows
// whether it is changed.
func (p *Provider) ChangePassword(ctx context.Context, c Change) (there string, err error) {
	defer c.Current.wipe()
	defer c.New.wipe()
	switch {
	case c.Session == "":
		return "", refuse(NoSession, "there is no session at the provider")
	case len(c.Current.bytes()) == 0:
		return "", refuse(Wrong, "there is no current password")
	case len(c.New.bytes()) == 0:
		return "", refuse(Weak, "there is no new password")
	}
	a, err := p.describe(ctx)
	if err != nil {
		return "", err
	}
	if err := p.offers(a.Password, "does not let programs change passwords"); err != nil {
		return "", err
	}
	answer, err := p.postFrom(ctx, a.Password, c.From, url.Values{"sid": {c.Session}}, a.basic(),
		web.Typed{Name: "current_password", Text: c.Current.bytes()}, web.Typed{Name: "new_password", Text: c.New.bytes()})
	if err != nil {
		return "", err
	}
	said := read(answer)
	switch {
	case answer.Status == http.StatusOK:
		return "", nil
	case said.elsewhere() && strings.HasPrefix(said.Location, p.issuer+"/"):
		return said.Location, nil
	case said.elsewhere():
		return "", refuse(Unavailable, "idp sends people to %q", web.Clean(said.Location))
	}
	return "", said.refusal(map[string]Kind{"access_denied": Wrong, "weak_password": Weak, "invalid_grant": NoSession})
}

// postFrom is a post for somebody whose browser is there.
func (p *Provider) postFrom(ctx context.Context, address string, from netip.Addr, form url.Values, basic bool, typed ...web.Typed) (web.Answer, error) {
	if !from.IsValid() {
		return web.Answer{}, refuse(Invalid, "the address of the browser is missing")
	}
	form.Set("client_ip", from.Unmap().WithZone("").String())
	return p.post(ctx, address, form, basic, typed...)
}

// offers says whether programs can ask for something at this address, which the
// provider named.
func (p *Provider) offers(address, not string) error {
	switch {
	case address == "":
		return refuse(NotAllowed, "the provider %s", not)
	case !p.way.Own(address):
		return refuse(Unavailable, "the provider names %q, which is %s", web.Clean(address), p.not("not for programs"))
	}
	return nil
}

// words are what idp answers a program that asks for somebody.
type words struct {
	Code        string `json:"authorization_code"`
	Reference   string `json:"request_uri"`
	Location    string `json:"location"`
	Error       string `json:"error"`
	Description string `json:"error_description"`

	answer web.Answer
}

func read(answer web.Answer) words {
	said := words{answer: answer}
	_ = json.Unmarshal(answer.Body, &said) // what cannot be read is empty
	return said
}

// elsewhere: they have to do it on idp's own page.
func (w words) elsewhere() bool {
	return w.answer.Status == http.StatusBadRequest && w.Error == "redirect_to_web"
}

// refusal is what a no means. Some words mean something at one endpoint only.
func (w words) refusal(here map[string]Kind) error {
	kind := Unavailable
	switch w.answer.Status {
	case http.StatusTooManyRequests:
		kind = SlowDown
	case http.StatusBadRequest:
		if own, known := here[w.Error]; known {
			kind = own
		} else if w.Error == "unauthorized_client" {
			kind = NotAllowed
		}
	}
	r := &Refusal{Kind: kind, Reason: web.Refused(w.answer)}
	if kind == Weak {
		r.Tell = web.Line(w.Description, 300)
	}
	return r
}

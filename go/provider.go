package idpkit

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
	"code.jeanavril.com/jean/idp-kit/go/rights"
)

const (
	// maxAnswer: bytes of one.
	maxAnswer = 1 << 20
	// A provider that did not answer is not asked again before: else everybody
	// who tries waits out the time behind the one before.
	failedFor = 10 * time.Second
	// anew: whoever signed in there within so many seconds has done it again
	// already. Less than what the guard calls lately: there has to be time left
	// to do what it was for.
	anew = "300"
)

// Provider is one provider, for as long as the service runs. It remembers where
// things are there, and no person.
type Provider struct {
	issuer, redirect string
	way              *web.Way
	now              func() time.Time // for what is remembered; tests turn it on

	// Held while asking, so that one request at a time does: anybody may begin
	// a sign-in.
	aboutMu  sync.Mutex
	about    *about
	aboutAt  time.Time
	failed   error
	failedAt time.Time

	keys web.Keys
}

// Format prints the provider without the secret.
func (p *Provider) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "Provider(%s)", p.issuer)
}

// Issuer is the provider's own name for itself, an address. What an account is
// linked with belongs to it.
func (p *Provider) Issuer() string { return p.issuer }

// Host is the part of it that people know: "Sign in with id.example.org". With
// its port, if it has one of its own.
func (p *Provider) Host() string {
	_, name, _ := strings.Cut(host(p.issuer), "://")
	return name
}

// about is what the provider says about itself (OpenID Connect Discovery 1.0).
type about struct {
	Issuer      string   `json:"issuer"`
	Authorize   string   `json:"authorization_endpoint"`
	Token       string   `json:"token_endpoint"`
	Keys        string   `json:"jwks_uri"`
	Push        string   `json:"pushed_authorization_request_endpoint"`
	Challenge   string   `json:"authorization_challenge_endpoint"`
	Password    string   `json:"idp_password_endpoint"`
	AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	Prompts     []string `json:"prompt_values_supported"`
	SendsIssuer bool     `json:"authorization_response_iss_parameter_supported"`
}

// prompt is the page to open for a wish. A provider that does not say what it
// understands gets what every one does: Google says nothing.
func (a *about) prompt(wish Wish) string {
	create, login := slices.Contains(a.Prompts, "create"), slices.Contains(a.Prompts, "login")
	switch {
	case wish.prompt == "create" && create, wish.prompt == "login" && login:
		return wish.prompt
	case wish.prompt != "login" && (create || login):
		return ""
	}
	return "select_account"
}

// basic says whether the secret goes into the header. Said outright: trying both
// ways would show the code twice, and it works once.
func (a *about) basic() bool {
	return slices.Contains(a.AuthMethods, "client_secret_basic") || !slices.Contains(a.AuthMethods, "client_secret_post")
}

// New checks the settings. It opens no connection.
func New(s Settings) (*Provider, error) { return made(s, false) }

// NewPublic does the same for a provider that somebody has named whom the service
// does not trust with its own network: the administrator of one of many customers.
//
// The service goes to public addresses only, for the description and for
// everything that it names, and looks at the address that it connects to, not at
// one from before. So no name can lead it to a private network, to this machine
// or to the data service of a cloud. The issuer needs https and a name; a proxy
// from the environment is not used. What is refused is Unavailable, with the
// reason for the log.
//
// Every provider of oidctest that runs in this program is let through, and
// nothing else.
func NewPublic(s Settings) (*Provider, error) { return made(s, true) }

func made(s Settings, public bool) (*Provider, error) {
	for _, wrong := range []error{
		web.Fits("issuer", s.Issuer), web.Fits("redirect", s.Redirect), web.Named(s.ClientID, string(s.ClientSecret)),
	} {
		if wrong != nil {
			return nil, wrong
		}
	}
	client := web.Client(nil)
	if public {
		if u, err := url.Parse(s.Issuer); err != nil || !web.Open(u) {
			return nil, fmt.Errorf("issuer %q: needs https and a name, as strangers can reach it", s.Issuer)
		}
		client = web.Public()
	}
	issuer := strings.TrimRight(s.Issuer, "/")
	way := &web.Way{HTTP: client, Public: public, At: issuer, ID: s.ClientID, Secret: string(s.ClientSecret), Issuer: issuer}
	return over(way, issuer, s.Redirect), nil
}

// over is the provider at the end of a way. Only the browser goes to its public
// address, if the way leads elsewhere.
func over(way *web.Way, issuer, redirect string) *Provider {
	return &Provider{issuer: issuer, redirect: redirect, way: way, now: time.Now}
}

// Begin says where to send the browser, and what to keep until it is back.
func (p *Provider) Begin(ctx context.Context, wish Wish) (address string, trip Trip, err error) {
	a, err := p.describe(ctx)
	if err != nil {
		return "", Trip{}, err
	}
	more := url.Values{}
	for name, value := range map[string]string{
		"prompt": a.prompt(wish), "login_hint": wish.hint, "idp_purpose": string(wish.purpose),
		"move_email": wish.moving.Email, "move_name": wish.moving.Name, "move_hash": string(wish.moving.Hash),
	} {
		if value != "" {
			more.Set(name, value)
		}
	}
	if wish.moving.Administrative {
		more.Set("move_administrative", "true")
	}
	return p.leave(ctx, a, more, Trip{Purpose: wish.purpose, Subject: wish.subject})
}

// Prove does the same for somebody who is signed in here and has to show once
// more that it is them: what Answer.Needs of the guard says. Only subject can
// come back from this trip, and only having signed in there like this. Then put
// Person.SignedIn into the session that began it; nothing else about the session
// changes.
func (p *Provider) Prove(ctx context.Context, needed rights.Need, subject string) (address string, trip Trip, err error) {
	a, err := p.describe(ctx)
	if err != nil {
		return "", Trip{}, err
	}
	more := url.Values{"max_age": {anew}}
	switch needed {
	case rights.WithSecondFactor:
		more.Set("acr_values", "2")
	case rights.WithPasskey:
		more.Set("acr_values", "phr")
	}
	return p.leave(ctx, a, more, Trip{Proves: &Proves{Subject: subject, Needed: needed.String()}})
}

// packed is the trip with what only this one has, and what to ask for on it.
func (p *Provider) packed(trip Trip) (Trip, url.Values) {
	trip.State, trip.Nonce, trip.Verifier = web.Random(), web.Random(), web.Random()
	challenge := sha256.Sum256([]byte(trip.Verifier))
	return trip, url.Values{
		"redirect_uri": {p.redirect}, "scope": {"openid email profile"},
		"state": {trip.State}, "nonce": {trip.Nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}
}

func (p *Provider) leave(ctx context.Context, a *about, more url.Values, trip Trip) (string, Trip, error) {
	trip, asked := p.packed(trip)
	asked.Set("response_type", "code")
	maps.Copy(asked, more)
	// What a program says about an account is nothing for the browser, and idp
	// believes it only from the program itself.
	if trip.Purpose != "" || (p.way.Signs() && a.Push != "") {
		reference, err := p.push(ctx, a.Push, asked)
		if err != nil {
			return "", Trip{}, err
		}
		// The browser carries the reference and nothing else.
		asked = url.Values{"request_uri": {reference}}
	}
	address, err := p.page(a, asked)
	if err != nil {
		return "", Trip{}, err
	}
	return address, trip, nil
}

// page is where the browser goes with this.
func (p *Provider) page(a *about, carries url.Values) (string, error) {
	page, err := url.Parse(a.Authorize)
	if err != nil {
		return "", refuse(Unavailable, "%v", err)
	}
	carries.Set("client_id", p.way.ID)
	q := page.Query()
	maps.Copy(q, carries)
	page.RawQuery = q.Encode()
	return page.String(), nil
}

// push puts the request down at the provider (RFC 9126).
func (p *Provider) push(ctx context.Context, address string, asked url.Values) (string, error) {
	if err := p.offers(address, "does not take requests from programs"); err != nil {
		return "", err
	}
	answer, err := p.post(ctx, address, asked, true)
	if err != nil {
		return "", err
	}
	said := read(answer)
	if answer.Status < 200 || answer.Status > 299 || said.Reference == "" {
		return "", said.refusal(nil)
	}
	return said.Reference, nil
}

// Finish says who came back. The query is the callback's, as it arrived. A trip
// is good for one call: take it out of the store before.
func (p *Provider) Finish(ctx context.Context, trip Trip, query string) (Person, error) {
	q, err := url.ParseQuery(strings.TrimPrefix(query, "?"))
	if err != nil {
		return Person{}, refuse(Invalid, "the answer: %v", err)
	}
	for _, name := range []string{"code", "state", "iss", "error"} {
		if len(q[name]) > 1 { // RFC 6749, 3.1: none more than once
			return Person{}, refuse(Invalid, "the answer names %s twice", name)
		}
	}
	a, err := p.describe(ctx)
	if err != nil {
		return Person{}, err
	}
	// RFC 9207: whose answer it is, before anything in it is believed.
	switch {
	case q.Has("iss") && q.Get("iss") != a.Issuer:
		return Person{}, refuse(Invalid, "the answer comes from %q", web.Clean(q.Get("iss")))
	case !q.Has("iss") && a.SendsIssuer:
		return Person{}, refuse(Invalid, "the answer does not say whose it is")
	case trip.State == "" || q.Get("state") != trip.State:
		return Person{}, refuse(Invalid, "the answer belongs to another sign-in")
	case q.Has("error"):
		kind := Invalid
		switch q.Get("error") {
		case "server_error", "temporarily_unavailable":
			kind = Unavailable
		case "access_denied", "login_required", "interaction_required", "consent_required", "account_selection_required":
			kind = Cancelled
		}
		return Person{}, refuse(kind, "the provider says %q", web.Clean(q.Get("error")))
	case q.Get("code") == "":
		return Person{}, refuse(Invalid, "the answer has no code")
	}
	return p.arrive(ctx, a, trip, q.Get("code"))
}

// arrive makes a person out of a code.
func (p *Provider) arrive(ctx context.Context, a *about, trip Trip, code string) (Person, error) {
	raw, err := p.redeem(ctx, a, code, trip)
	if err != nil {
		return Person{}, err
	}
	token, err := parse(raw)
	if err != nil {
		return Person{}, err
	}
	keys, err := p.keysFor(ctx, a, token)
	if err != nil {
		return Person{}, err
	}
	who, err := token.read(keys, a.Issuer, p.way.ID, trip, time.Now())
	switch {
	case err != nil:
	case trip.Purpose == Separate && (trip.Subject == "" || who.Subject != trip.Subject):
		err = refuse(SomebodyElse, "somebody else came back")
	case trip.Proves != nil:
		err = trip.Proves.hold(who)
	}
	if err != nil {
		return Person{}, err
	}
	return who, nil
}

// hold: the provider may not have done what it was asked for.
func (p *Proves) hold(who Person) error {
	if p.Subject == "" || who.Subject != p.Subject {
		return refuse(SomebodyElse, "somebody else came back")
	}
	needed, err := rights.ParseNeed(p.Needed)
	if err != nil {
		return refuse(Invalid, "the trip: %v", err)
	}
	now := who.SignedIn.Now(netip.Addr{})
	if needed.Met(now) {
		return nil
	}
	ago := "not said when"
	if now.SignedIn != nil {
		ago = fmt.Sprintf("%d s ago", *now.SignedIn)
	}
	return refuse(NotEnough, "asked for %s; signed in %s, with %q", needed, ago, who.SignedIn.Strength)
}

// redeem exchanges the code for an ID token.
func (p *Provider) redeem(ctx context.Context, a *about, code string, trip Trip) (string, error) {
	answer, err := p.post(ctx, a.Token, url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {p.redirect}, "code_verifier": {trip.Verifier},
	}, a.basic())
	if err != nil {
		return "", err
	}
	status := answer.Status
	var said struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	_ = json.Unmarshal(answer.Body, &said) // nothing to read is said below
	switch {
	case status >= 400 && status < 500:
		return "", refuse(Invalid, "the token endpoint says %d %q", status, web.Clean(said.Error))
	case status < 200 || status > 299:
		return "", refuse(Unavailable, "the token endpoint says %d %q", status, web.Clean(said.Error))
	case said.IDToken == "":
		return "", refuse(Invalid, "the token endpoint sent no ID token")
	}
	return said.IDToken, nil
}

// describe is the provider's own description, kept for a while.
func (p *Provider) describe(ctx context.Context) (*about, error) {
	p.aboutMu.Lock()
	defer p.aboutMu.Unlock()
	if p.about != nil && p.now().Sub(p.aboutAt) < web.Kept {
		return p.about, nil
	}
	if p.failed != nil && p.now().Sub(p.failedAt) < failedFor {
		return nil, p.failed
	}
	// Others wait for this answer, so it does not end with this browser.
	a, err := p.discover(context.WithoutCancel(ctx))
	if err != nil {
		p.failed, p.failedAt = err, p.now()
		return nil, err
	}
	p.about, p.aboutAt, p.failed = a, p.now(), nil
	return a, nil
}

func (p *Provider) discover(ctx context.Context) (*about, error) {
	at := p.way.At + "/.well-known/openid-configuration"
	var a about
	if err := p.get(ctx, at, &a); err != nil {
		return nil, err
	}
	if strings.TrimRight(a.Issuer, "/") != p.issuer {
		return nil, refuse(Unavailable, "%s names the issuer %q", at, web.Clean(a.Issuer))
	}
	for _, address := range []string{a.Authorize, a.Token, a.Keys} {
		if !p.way.Fits(address) {
			return nil, refuse(Unavailable, "%s names %q, which is %s", at, web.Clean(address), p.not("not https"))
		}
	}
	// What this program asks for itself stays on the way that it trusts.
	for _, address := range []string{a.Token, a.Keys, a.Push} {
		if p.way.Signs() && !strings.HasPrefix(address, p.way.At+"/") {
			return nil, refuse(Unavailable, "%s does not name its own addresses for programs", at)
		}
	}
	return &a, nil
}

// not is what an address is that does not fit.
func (p *Provider) not(usual string) string {
	if p.way.Public {
		return web.Inside
	}
	return usual
}

// keysFor are the keys that may have signed a token.
func (p *Provider) keysFor(ctx context.Context, a *about, t *token) ([]jose.JSONWebKey, error) {
	return p.keys.For(t.header(), p.now(), func() ([]json.RawMessage, error) {
		var set struct {
			Keys []json.RawMessage `json:"keys"`
		}
		err := p.get(context.WithoutCancel(ctx), a.Keys, &set)
		return set.Keys, err
	})
}

func (p *Provider) get(ctx context.Context, address string, into any) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return refuse(Unavailable, "%v", err)
	}
	answer, err := p.call(r)
	if err != nil {
		return err
	}
	if answer.Status != http.StatusOK {
		return refuse(Unavailable, "%s says %d", address, answer.Status)
	}
	if err := json.Unmarshal(answer.Body, into); err != nil {
		return refuse(Unavailable, "%s: %v", address, err)
	}
	return nil
}

func (p *Provider) call(r *http.Request) (web.Answer, error) {
	ctx, cancel := context.WithTimeout(r.Context(), web.Patience)
	defer cancel()
	answer, err := p.way.Call(r.WithContext(ctx), maxAnswer)
	if err != nil {
		return web.Answer{}, refuse(Unavailable, "%v", err)
	}
	return answer, nil
}

func (p *Provider) post(ctx context.Context, address string, form url.Values, basic bool, typed ...web.Typed) (web.Answer, error) {
	r, err := p.way.Post(ctx, address, form, basic, typed...)
	if err != nil {
		return web.Answer{}, refuse(Unavailable, "%v", err)
	}
	return p.call(r)
}

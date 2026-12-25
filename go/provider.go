package idpkit

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	// patience is for one answer, maxAnswer its bytes.
	patience  = 10 * time.Second
	maxAnswer = 1 << 20
	// kept: how long addresses and keys are.
	kept = time.Hour
	// A provider that did not answer is not asked again before: else everybody
	// who tries waits out the time behind the one before.
	failedFor = 10 * time.Second
	// A key we do not know fetches the keys anew, but not more often than this.
	keysApart = 30 * time.Second
)

// Provider is one provider, for as long as the service runs. It remembers where
// things are there, and no person.
type Provider struct {
	settings Settings
	http     *http.Client
	now      func() time.Time // for what is remembered; tests turn it on

	// Held while asking, so that one request at a time does: anybody may begin
	// a sign-in.
	aboutMu  sync.Mutex
	about    *about
	aboutAt  time.Time
	failed   error
	failedAt time.Time

	keysMu sync.Mutex
	keys   []jose.JSONWebKey
	keysAt time.Time
}

// Format prints the provider without the secret.
func (p *Provider) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "Provider(%s)", p.settings.Issuer)
}

// about is what the provider says about itself (OpenID Connect Discovery 1.0).
type about struct {
	Issuer      string   `json:"issuer"`
	Authorize   string   `json:"authorization_endpoint"`
	Token       string   `json:"token_endpoint"`
	Keys        string   `json:"jwks_uri"`
	AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	Prompts     []string `json:"prompt_values_supported"`
	SendsIssuer bool     `json:"authorization_response_iss_parameter_supported"`
}

// prompt is the page to open for a wish. A provider that does not say what it
// understands gets what every one does: Google says nothing.
func (a *about) prompt(wish Wish) string {
	create, login := slices.Contains(a.Prompts, "create"), slices.Contains(a.Prompts, "login")
	switch {
	case wish == SignUp && create:
		return "create"
	case wish == Again && login:
		return "login"
	case wish != Again && (create || login):
		return ""
	}
	return "select_account"
}

// basic says whether the secret goes into the header. Said outright: trying both
// ways would show the code twice, and it works once.
func (a *about) basic() bool {
	return slices.Contains(a.AuthMethods, "client_secret_basic") || !slices.Contains(a.AuthMethods, "client_secret_post")
}

// safe: https, or http on this machine. A code and the secret travel over it.
func safe(u *url.URL) bool {
	here := slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, u.Hostname())
	return u.Host != "" && (u.Scheme == "https" || (u.Scheme == "http" && here))
}

// New checks the settings. It opens no connection.
func New(s Settings) (*Provider, error) {
	for _, a := range []struct{ name, address string }{{"issuer", s.Issuer}, {"redirect", s.Redirect}} {
		u, err := url.Parse(a.address)
		switch {
		case err != nil:
			return nil, fmt.Errorf("%s %q: %w", a.name, a.address, err)
		case !safe(u):
			return nil, fmt.Errorf("%s %q: needs https (http only on this machine)", a.name, a.address)
		case u.RawQuery != "" || u.Fragment != "" || u.User != nil:
			return nil, fmt.Errorf("%s %q: without a query, a fragment or a login", a.name, a.address)
		}
	}
	if s.ClientID == "" {
		return nil, errors.New("client id: missing")
	}
	if s.ClientSecret == "" {
		return nil, errors.New("client secret: missing")
	}
	s.Issuer = strings.TrimRight(s.Issuer, "/")
	client := &http.Client{
		Timeout: patience,
		// Following one would carry the secret somewhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Provider{settings: s, http: client, now: time.Now}, nil
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

// Begin says where to send the browser, and what to keep until it is back.
func (p *Provider) Begin(ctx context.Context, wish Wish) (address string, trip Trip, err error) {
	a, err := p.describe(ctx)
	if err != nil {
		return "", Trip{}, err
	}
	page, err := url.Parse(a.Authorize)
	if err != nil {
		return "", Trip{}, refuse(Unavailable, "%v", err)
	}
	trip = Trip{State: random(), Nonce: random(), Verifier: random()}
	challenge := sha256.Sum256([]byte(trip.Verifier))
	q := page.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.settings.ClientID)
	q.Set("redirect_uri", p.settings.Redirect)
	q.Set("scope", "openid email profile")
	q.Set("state", trip.State)
	q.Set("nonce", trip.Nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	q.Set("code_challenge_method", "S256")
	if prompt := a.prompt(wish); prompt != "" {
		q.Set("prompt", prompt)
	}
	page.RawQuery = q.Encode()
	return page.String(), trip, nil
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
		return Person{}, refuse(Invalid, "the answer comes from %q", clean(q.Get("iss")))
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
		return Person{}, refuse(kind, "the provider says %q", clean(q.Get("error")))
	case q.Get("code") == "":
		return Person{}, refuse(Invalid, "the answer has no code")
	}
	raw, err := p.redeem(ctx, a, q.Get("code"), trip)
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
	return token.read(keys, a.Issuer, p.settings.ClientID, trip.Nonce, time.Now())
}

// redeem exchanges the code for an ID token.
func (p *Provider) redeem(ctx context.Context, a *about, code string, trip Trip) (string, error) {
	id, secret := p.settings.ClientID, string(p.settings.ClientSecret)
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {p.settings.Redirect}, "code_verifier": {trip.Verifier},
	}
	if !a.basic() {
		form.Set("client_id", id)
		form.Set("client_secret", secret)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return "", refuse(Unavailable, "%v", err)
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if a.basic() {
		// RFC 6749, 2.3.1: both parts are encoded like a form first.
		r.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret))
	}
	status, body, err := p.call(r)
	if err != nil {
		return "", err
	}
	var said struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	_ = json.Unmarshal(body, &said) // nothing to read is said below
	switch {
	case status >= 400 && status < 500:
		return "", refuse(Invalid, "the token endpoint says %d %q", status, clean(said.Error))
	case status < 200 || status > 299:
		return "", refuse(Unavailable, "the token endpoint says %d %q", status, clean(said.Error))
	case said.IDToken == "":
		return "", refuse(Invalid, "the token endpoint sent no ID token")
	}
	return said.IDToken, nil
}

// describe is the provider's own description, kept for a while.
func (p *Provider) describe(ctx context.Context) (*about, error) {
	p.aboutMu.Lock()
	defer p.aboutMu.Unlock()
	if p.about != nil && p.now().Sub(p.aboutAt) < kept {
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
	at := p.settings.Issuer + "/.well-known/openid-configuration"
	var a about
	if err := p.get(ctx, at, &a); err != nil {
		return nil, err
	}
	if strings.TrimRight(a.Issuer, "/") != p.settings.Issuer {
		return nil, refuse(Unavailable, "%s names the issuer %q", at, clean(a.Issuer))
	}
	for _, address := range []string{a.Authorize, a.Token, a.Keys} {
		if u, err := url.Parse(address); err != nil || !safe(u) {
			return nil, refuse(Unavailable, "%s names %q, which is not https", at, clean(address))
		}
	}
	return &a, nil
}

// keysFor are the keys that may have signed a token.
func (p *Provider) keysFor(ctx context.Context, a *about, t *token) ([]jose.JSONWebKey, error) {
	p.keysMu.Lock()
	defer p.keysMu.Unlock()
	fit := t.fitting(p.keys)
	// An old list may hold a key that the provider has withdrawn.
	enough := kept
	if len(fit) == 0 {
		enough = keysApart
	}
	if !p.keysAt.IsZero() && p.now().Sub(p.keysAt) < enough {
		return fit, nil
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := p.get(context.WithoutCancel(ctx), a.Keys, &set); err != nil {
		return nil, err
	}
	p.keys, p.keysAt = nil, p.now()
	for _, raw := range set.Keys {
		// One that this library cannot read is skipped: there may be others.
		var k jose.JSONWebKey
		if json.Unmarshal(raw, &k) == nil {
			p.keys = append(p.keys, k)
		}
	}
	return t.fitting(p.keys), nil
}

func (p *Provider) get(ctx context.Context, address string, into any) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return refuse(Unavailable, "%v", err)
	}
	status, body, err := p.call(r)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return refuse(Unavailable, "%s says %d", address, status)
	}
	if err := json.Unmarshal(body, into); err != nil {
		return refuse(Unavailable, "%s: %v", address, err)
	}
	return nil
}

func (p *Provider) call(r *http.Request) (status int, body []byte, err error) {
	r.Header.Set("Accept", "application/json")
	r.Header.Set("User-Agent", "idp-kit")
	res, err := p.http.Do(r)
	if err != nil {
		return 0, nil, refuse(Unavailable, "%v", err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err = io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		return 0, nil, refuse(Unavailable, "%v", err)
	}
	if len(body) > maxAnswer {
		return 0, nil, refuse(Unavailable, "%s: the answer is too long", r.URL)
	}
	return res.StatusCode, body, nil
}

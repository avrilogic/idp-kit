// Package oidctest is an OpenID Connect provider for tests: a real server on
// this machine. Whoever comes to its page is signed in at once, and every part
// of what it says can be spoiled.
//
//	there := oidctest.New()
//	defer there.Close()
//	provider, err := idpkit.New(there.Settings("http://localhost/back"))
//	address, trip, err := provider.Begin(ctx, idpkit.SignIn)
//	person, err := provider.Finish(ctx, trip, there.Visit(address))
//
// It gives rights as well: [Provider.Guard], [Provider.Give]. And a program can
// connect itself with it: [Provider.Line].
package oidctest

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	idpkit "code.jeanavril.com/jean/idp-kit/go"
)

// The service as the test provider knows it.
const (
	ClientID     = "service"
	ClientSecret = "a secret: with + and % in it"
)

const discovery = "/.well-known/openid-configuration"

// Switches say what goes wrong. They can also be read from JSON, as in cases/.
//
// The maps change what is said: nil leaves a value out, {"in": -300} is the time
// five minutes ago, "{issuer}" and "{client}" are filled in.
type Switches struct {
	// Claims changes the ID token: who comes, and lies about them.
	Claims map[string]any `json:"claims"`
	// Answer changes what the browser is sent back with.
	Answer map[string]any `json:"answer"`
	// Discovery changes the description of the provider.
	Discovery map[string]any `json:"discovery"`
	// Sign says who signs the ID token.
	Sign Sign `json:"sign"`
	// Padding makes the description longer by so many bytes.
	Padding int `json:"padding"`
	// Down answers nothing but errors.
	Down bool `json:"down"`
	// TokenStatus is what the token endpoint says instead of a token.
	TokenStatus int `json:"token_status"`
	// Rights changes them: {"version": 1} are old ones, {"news": 1} come from a
	// newer idp, {"program": "other"} are another program's.
	Rights map[string]any `json:"rights"`
	// RightsSays is what is said instead of the rights.
	RightsSays *Says `json:"rights_says"`
	// ManifestSays is what is said about the manifest, instead of taking it.
	ManifestSays *Says `json:"manifest_says"`
	// Slow says everything about manifest and rights so many milliseconds late.
	Slow int `json:"slow"`
	// Silent never says anything about them.
	Silent bool `json:"silent"`
	// RegisterSays is what is said to a program that registers itself, instead of
	// doing it.
	RegisterSays *Says `json:"register_says"`
	// AnswerLost registers it, and the answer gets lost.
	AnswerLost bool `json:"answer_lost"`
	// MayAsk lets a program without a pairing key wait for [Provider.Approve].
	MayAsk bool `json:"may_ask"`
}

// Sign says who signs the ID token.
type Sign string

const (
	// Right is the provider, with its published key.
	Right Sign = ""
	// None: nobody, alg is none.
	None Sign = "none"
	// Secret is whoever knows the service's own secret.
	Secret Sign = "secret"
	// Unpublished is a key that is not published.
	Unpublished Sign = "unpublished"
	// Stranger signs under the name of the published key.
	Stranger Sign = "stranger"
	// Missing: there is no ID token.
	Missing Sign = "missing"
)

// Provider is the provider.
type Provider struct {
	*httptest.Server

	mu       sync.Mutex
	switches Switches
	key      *ecdsa.PrivateKey
	counter  int
	codes    map[string]url.Values
	asked    map[string]int
	given    given
	program  program
	pushed   map[string]url.Values
	// issuer and at are what it calls itself, if something stands in front of it.
	issuer, at string
}

// New starts it on a free port; Close stops it.
func New() *Provider {
	p := &Provider{key: newKey(), counter: 1, codes: map[string]url.Values{}, asked: map[string]int{}, given: newGiven(), program: newProgram(), pushed: map[string]url.Values{}}
	mux := http.NewServeMux()
	for path, h := range map[string]http.HandlerFunc{
		"GET " + discovery: p.describe, "GET /keys": p.keys, "GET /authorize": p.authorize, "POST /token": p.token,
		"GET /ca": p.ca, "POST /par": p.push, "POST " + registerPath: p.register,
	} {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.asked[r.URL.Path]++
			h(w, r)
		})
	}
	mux.HandleFunc("POST "+manifestPath, p.manifest)
	mux.HandleFunc("POST "+bundlePath, p.bundle)
	p.Server = httptest.NewServer(mux)
	p.Behind(p.URL, p.URL)
	return p
}

// Behind: something stands in front of it, and from now on it calls itself by
// these names, one for people, one for programs.
func (p *Provider) Behind(issuer, at string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.issuer, p.at = issuer, at
}

func newKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	return k
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

// Settings of a service that uses it.
func (p *Provider) Settings(redirect string) idpkit.Settings {
	return idpkit.Settings{Issuer: p.URL, ClientID: ClientID, ClientSecret: ClientSecret, Redirect: redirect}
}

// Set says what goes wrong from now on, instead of what did before.
func (p *Provider) Set(s Switches) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.switches = s
	p.given.ring()
}

// Close stops it, also if somebody still waits for something new.
func (p *Provider) Close() {
	p.CloseClientConnections()
	p.Server.Close()
}

// ChangeKey signs with a new key from now on and publishes that one alone.
func (p *Provider) ChangeKey() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.counter++
	p.key = newKey()
}

// Asked is how often "/token", "/keys", "/par", the description,
// "/permissions/manifest", "/permissions/bundle" or "/oauth/register" was asked
// for.
func (p *Provider) Asked(path string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked[path]
}

// Visit does what a browser does at address, and returns the query it comes back
// to the service with.
func (p *Provider) Visit(address string) string {
	browser := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	p.mu.Lock()
	address = strings.Replace(address, p.issuer, p.URL, 1)
	p.mu.Unlock()
	res, err := browser.Get(address)
	must(err)
	defer func() { _ = res.Body.Close() }()
	back, err := res.Location()
	must(err)
	return back.RawQuery
}

// change applies changes to what is said.
func (p *Provider) change(said, changes map[string]any) {
	for name, change := range changes {
		if change == nil {
			delete(said, name)
			continue
		}
		if o, ok := change.(map[string]any); ok && o["in"] != nil {
			seconds, ok := o["in"].(float64)
			if !ok {
				panic(fmt.Sprintf("%s: seconds as a number", name))
			}
			change = time.Now().Unix() + int64(seconds)
		}
		said[name] = p.fill(change)
	}
}

func (p *Provider) fill(v any) any {
	switch v := v.(type) {
	case string:
		return strings.NewReplacer("{issuer}", p.issuer, "{client}", ClientID).Replace(v)
	case []any:
		filled := slices.Clone(v)
		for i := range filled {
			filled[i] = p.fill(filled[i])
		}
		return filled
	}
	return v
}

func say(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (p *Provider) describe(w http.ResponseWriter, _ *http.Request) {
	if p.switches.Down {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	about := map[string]any{
		"issuer": p.issuer, "authorization_endpoint": p.issuer + "/authorize",
		"token_endpoint": p.at + "/token", "jwks_uri": p.at + "/keys", "pushed_authorization_request_endpoint": p.at + "/par",
		"response_types_supported": []string{"code"}, "id_token_signing_alg_values_supported": []string{"ES256"},
		"token_endpoint_auth_methods_supported":          []string{"client_secret_basic", "client_secret_post"},
		"authorization_response_iss_parameter_supported": true,
		"prompt_values_supported":                        []string{"none", "login", "select_account", "create"},
	}
	p.change(about, p.switches.Discovery)
	if p.switches.Padding > 0 {
		about["padding"] = strings.Repeat("x", p.switches.Padding)
	}
	say(w, http.StatusOK, about)
}

func (p *Provider) keyName() string { return fmt.Sprintf("k%d", p.counter) }

func (p *Provider) keys(w http.ResponseWriter, _ *http.Request) {
	if p.switches.Down {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	// One that nobody can read must not disturb the other.
	strange := map[string]string{"kty": "new", "kid": "strange"}
	say(w, http.StatusOK, map[string]any{"keys": []any{strange, jose.JSONWebKey{Key: p.key.Public(), KeyID: p.keyName(), Algorithm: "ES256", Use: "sig"}}})
}

func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	// A reference works once, and nothing beside it counts.
	if reference := q.Get("request_uri"); reference != "" {
		q = p.pushed[reference]
		delete(p.pushed, reference)
	}
	back := map[string]any{"state": q.Get("state"), "iss": p.issuer}
	if q.Get("client_id") == ClientID && q.Get("response_type") == "code" && slices.Contains(strings.Fields(q.Get("scope")), "openid") &&
		q.Get("code_challenge_method") == "S256" && q.Get("code_challenge") != "" && q.Get("nonce") != "" {
		code := rand.Text()
		back["code"] = code
		p.codes[code] = q
	} else {
		back["error"] = "invalid_request"
	}
	p.change(back, p.switches.Answer)
	answer := url.Values{}
	for name, value := range back {
		answer.Set(name, fmt.Sprint(value))
	}
	w.Header().Set("Location", q.Get("redirect_uri")+"?"+answer.Encode())
	w.WriteHeader(http.StatusSeeOther)
}

// basic is name and password of the header, each encoded like a form (RFC 6749,
// 2.3.1).
func basic(r *http.Request) (id, secret string, inHeader bool) {
	id, secret, inHeader = r.BasicAuth()
	id, _ = url.QueryUnescape(id)
	secret, _ = url.QueryUnescape(secret)
	return id, secret, inHeader
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if s := p.switches.TokenStatus; s != 0 {
		w.Header().Set("Location", p.URL+"/token")
		w.WriteHeader(s)
		return
	}
	_, _, inHeader := basic(r)
	formOnly := reflect.DeepEqual(p.switches.Discovery["token_endpoint_auth_methods_supported"], []any{"client_secret_post"})
	if (formOnly && inHeader) || !p.knows(r) {
		say(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	// A code works once.
	began := p.codes[r.PostFormValue("code")]
	delete(p.codes, r.PostFormValue("code"))
	challenge := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	if began == nil || began.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(challenge[:]) ||
		began.Get("redirect_uri") != r.PostFormValue("redirect_uri") || r.PostFormValue("grant_type") != "authorization_code" {
		say(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	now := time.Now().Unix()
	// Whoever comes signs in as strongly as is asked for.
	strength := cmp.Or(began.Get("acr_values"), "1")
	claims := map[string]any{
		"iss": p.issuer, "sub": "sub-1", "aud": ClientID, "nonce": began.Get("nonce"), "iat": now, "exp": now + 120,
		"auth_time": now, "acr": strength,
		"email": "ada@example.org", "email_verified": true, "name": "Ada",
	}
	p.change(claims, p.switches.Claims)
	tokens := map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 120}
	if raw := p.sign(claims); raw != "" {
		tokens["id_token"] = raw
	}
	say(w, http.StatusOK, tokens)
}

func (p *Provider) sign(claims map[string]any) string {
	body, err := json.Marshal(claims)
	must(err)
	key, name := p.key, p.keyName()
	switch p.switches.Sign {
	case Missing:
		return ""
	case None:
		return part([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + part(body) + "."
	case Secret:
		text := part([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + part(body)
		mac := hmac.New(sha256.New, []byte(ClientSecret))
		mac.Write([]byte(text))
		return text + "." + part(mac.Sum(nil))
	case Unpublished:
		key, name = newKey(), "k0"
	case Stranger:
		key = newKey()
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: name}}, nil)
	must(err)
	signed, err := signer.Sign(body)
	must(err)
	raw, err := signed.CompactSerialize()
	must(err)
	return raw
}

func part(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

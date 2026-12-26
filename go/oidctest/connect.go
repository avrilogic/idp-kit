package oidctest

import (
	"crypto/sha256"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

// How a program connects itself with the provider for tests.

const registerPath = "/oauth/register"

// Code is the one of a program that asks to be connected.
const Code = "WDJB-MJHT"

// program is the one that registered itself.
type program struct {
	// open holds the pairing keys that nobody used yet.
	open      map[string]bool
	key       *jose.JSONWebKey
	redirects []any
	// seen is what was signed for one call.
	seen map[string]bool
	said map[string]any
	ca   string
	// asks is the key of a program that waits, with a no if there was one.
	asks   *jose.JSONWebKey
	denied bool
}

func newProgram() program { return program{open: map[string]bool{}, seen: map[string]bool{}} }

// Line is one with a new pairing key, for [idpkit.Idp.Connect].
func (p *Provider) Line() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := "idpp_" + web.Random()
	p.program.open[key] = true
	return p.issuer + "/#key=" + key
}

// SetCA is what it shows as the certificate of its CA, if something that ends
// TLS stands in front of it.
func (p *Provider) SetCA(pem string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.program.ca = pem
}

// Approve connects the program that asks, as an administrator with the code does.
func (p *Provider) Approve() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.program.key, p.program.asks = p.program.asks, nil
	p.program.redirects, _ = p.program.said["redirect_uris"].([]any)
}

// Decline says no to the program that asks.
func (p *Provider) Decline() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.program.denied = true
}

// Forget does not know the program any more that connected itself.
func (p *Provider) Forget() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.program.key = nil
}

// MoveProgram: the program that connected itself lives at these addresses now.
func (p *Provider) MoveProgram(redirects ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.program.redirects = nil
	for _, r := range redirects {
		p.program.redirects = append(p.program.redirects, r)
	}
}

// Registration is what a program said last about itself.
func (p *Provider) Registration() map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	return maps.Clone(p.program.said)
}

// signed reads what the holder of a key signed for one call. Without a key it is
// the one that stands in the header.
func (p *Provider) signed(token, typ string, key *jose.JSONWebKey) (map[string]any, *jose.JSONWebKey) {
	raw, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || raw.Signatures[0].Header.ExtraHeaders[jose.HeaderType] != typ {
		return nil, nil
	}
	if key == nil {
		key = raw.Signatures[0].Header.JSONWebKey
	}
	if key == nil || !key.IsPublic() {
		return nil, nil
	}
	body, err := raw.Verify(key)
	if err != nil {
		return nil, nil
	}
	var claims map[string]any
	_ = json.Unmarshal(body, &claims)
	id, _ := claims["jti"].(string)
	if id == "" || p.program.seen[id] {
		return nil, nil
	}
	p.program.seen[id] = true
	return claims, key
}

// knows says whether this is the service that the provider knows, by its
// password or by its own key.
func (p *Provider) knows(r *http.Request) bool {
	if signed := r.PostFormValue("client_assertion"); signed != "" {
		if p.program.key == nil {
			return false
		}
		claims, _ := p.signed(signed, "JWT", p.program.key)
		until, _ := claims["exp"].(float64)
		return r.PostFormValue("client_assertion_type") == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" &&
			r.PostFormValue("client_id") == ClientID && claims["iss"] == ClientID && claims["sub"] == ClientID &&
			claims["aud"] == p.issuer && int64(until) > time.Now().Unix()
	}
	id, secret, inHeader := basic(r)
	if !inHeader {
		id, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	return id == ClientID && secret == ClientSecret
}

func (p *Provider) register(w http.ResponseWriter, r *http.Request) {
	if s := p.switches.RegisterSays; s != nil {
		say(w, s.Status, s.Body)
		return
	}
	status, body := p.registered(r)
	if p.switches.AnswerLost {
		status, body = http.StatusBadGateway, nil
	}
	say(w, status, body)
}

func (p *Provider) registered(r *http.Request) (int, map[string]any) {
	claims, key := p.signed(r.Header.Get("DPoP"), "dpop+jwt", nil)
	at, _ := claims["iat"].(float64)
	if key == nil || claims["htm"] != http.MethodPost || claims["htu"] != p.at+registerPath || time.Since(time.Unix(int64(at), 0)).Abs() > time.Minute {
		return http.StatusBadRequest, map[string]any{"error": "invalid_dpop_proof"}
	}
	var said struct {
		Keys jose.JSONWebKeySet `json:"jwks"`
	}
	var all map[string]any
	body, _ := io.ReadAll(r.Body)
	_, _ = json.Unmarshal(body, &said), json.Unmarshal(body, &all)
	if len(said.Keys.Keys) != 1 || !same(&said.Keys.Keys[0], key) || all["token_endpoint_auth_method"] != "private_key_jwt" {
		return http.StatusBadRequest, map[string]any{"error": "invalid_client_metadata"}
	}
	if !same(p.program.key, key) {
		pairing, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if pairing == "" && p.switches.MayAsk && all["client_id"] == nil {
			return p.waits(all, key)
		}
		if !p.program.open[pairing] || all["client_id"] != nil {
			return http.StatusUnauthorized, map[string]any{"error": "invalid_token"}
		}
		delete(p.program.open, pairing)
		p.program.key = key
		p.program.redirects, _ = all["redirect_uris"].([]any)
	}
	p.program.said = all
	return http.StatusCreated, map[string]any{"client_id": ClientID, "redirect_uris": p.program.redirects}
}

func (p *Provider) waits(said map[string]any, key *jose.JSONWebKey) (int, map[string]any) {
	if !same(p.program.asks, key) {
		p.program.asks, p.program.denied = key, false
	}
	p.program.said = said
	if p.program.denied {
		return http.StatusForbidden, map[string]any{"error": "access_denied"}
	}
	return http.StatusAccepted, map[string]any{"code": Code, "link": p.issuer + "/admin/connect?code=" + Code, "interval": 1}
}

func same(a, b *jose.JSONWebKey) bool {
	return a != nil && b != nil && thumb(a) == thumb(b)
}

func thumb(k *jose.JSONWebKey) [sha256.Size]byte {
	raw, err := k.MarshalJSON()
	must(err)
	return sha256.Sum256(raw)
}

func (p *Provider) push(w http.ResponseWriter, r *http.Request) {
	if wrong := p.wrong(r, p.switches.PushSays, false); wrong != nil {
		say(w, wrong.status, wrong.body)
		return
	}
	say(w, http.StatusCreated, map[string]any{"request_uri": p.keep(maps.Clone(r.PostForm)), "expires_in": 60})
}

// keep puts a request down for the browser.
func (p *Provider) keep(q url.Values) string {
	reference := "urn:ietf:params:oauth:request_uri:" + web.Random()
	q.Set("client_id", ClientID)
	p.pushed[reference] = q
	return reference
}

func (p *Provider) ca(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte(p.program.ca))
}

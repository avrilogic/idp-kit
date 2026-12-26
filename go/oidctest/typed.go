package oidctest

import (
	"maps"
	"net/http"
	"net/netip"
	"net/url"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

// Passwords that were typed in a program.

const (
	challengePath = "/oauth/challenge"
	passwordPath  = "/oauth/password"
)

// Password is the one of whoever comes, until it is changed. Their address is
// ada@example.org, if the switches say nothing else.
const Password = "correct horse battery staple"

// SetPassword changes it.
func (p *Provider) SetPassword(password string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.password = password
}

func (p *Provider) challenge(w http.ResponseWriter, r *http.Request) {
	if wrong := p.wrong(r, p.switches.ChallengeSays, false); wrong != nil {
		say(w, wrong.status, wrong.body)
		return
	}
	no := func(why string) { say(w, http.StatusBadRequest, map[string]string{"error": why}) }
	q := maps.Clone(r.PostForm)
	right := q.Get("username") == p.claims(q)["email"] && q.Get("password") == p.password
	q.Del("password")
	switch {
	case !wellAsked(q):
		no("invalid_request")
	case !right:
		no("access_denied")
	case p.switches.RedirectToWeb:
		q.Set("response_type", "code")
		q.Set("login_hint", q.Get("username"))
		say(w, http.StatusBadRequest, map[string]any{"error": "redirect_to_web", "request_uri": p.keep(q), "expires_in": 90})
	default:
		if p.switches.CodeForAnother {
			q.Set("code_challenge", web.Random())
		}
		say(w, http.StatusOK, map[string]string{"authorization_code": p.code(q)})
	}
}

// wellAsked: everything is there that such a request needs, and nothing that
// needs a browser.
func wellAsked(q url.Values) bool {
	for _, name := range []string{"idp_purpose", "prompt", "max_age", "acr_values", "request_uri"} {
		if q.Has(name) {
			return false
		}
	}
	for _, name := range []string{"redirect_uri", "scope", "state", "nonce", "code_challenge"} {
		if q.Get(name) == "" {
			return false
		}
	}
	return q.Get("code_challenge_method") == "S256" && fromBrowser(q)
}

func fromBrowser(q url.Values) bool {
	_, err := netip.ParseAddr(q.Get("client_ip"))
	return err == nil
}

func (p *Provider) changePassword(w http.ResponseWriter, r *http.Request) {
	if wrong := p.wrong(r, p.switches.PasswordSays, false); wrong != nil {
		say(w, wrong.status, wrong.body)
		return
	}
	no := func(said map[string]string) { say(w, http.StatusBadRequest, said) }
	q := r.PostForm
	one := p.watched.sessions[q.Get("sid")]
	switch {
	case !fromBrowser(q):
		no(map[string]string{"error": "invalid_request"})
	case one == nil:
		no(map[string]string{"error": "invalid_grant"})
	case p.switches.RedirectToWeb:
		no(map[string]string{"error": "redirect_to_web", "location": p.issuer + "/account"})
	case q.Get("current_password") != p.password:
		no(map[string]string{"error": "access_denied"})
	case len(q.Get("new_password")) < 8:
		no(map[string]string{"error": "weak_password", "error_description": "please take at least 8 characters"})
	default:
		p.password = q.Get("new_password")
		for sid, other := range maps.Clone(p.watched.sessions) {
			if other.sub == one.sub && other != one {
				p.end(sid)
			}
		}
		p.given.ring()
		say(w, http.StatusOK, map[string]any{})
	}
}

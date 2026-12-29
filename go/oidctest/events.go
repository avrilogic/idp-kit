package oidctest

import (
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
	"code.jeanavril.com/jean/idp-kit/go/watch"
)

// What the provider for tests tells a program about sessions and accounts.
// Whoever signs in has a session, and it lasts until the test ends it.

const (
	ssfPath     = "/.well-known/ssf-configuration"
	grantPath   = "/oauth/token"
	pollPath    = "/events/poll"
	comparePath = "/events/compare"
	eventTypes  = "https://schemas.openid.net/secevent/"
)

// Events say what goes wrong with sessions and accounts.
type Events struct {
	// Late announces a sign-in so many milliseconds late.
	Late int `json:"late"`
	// Missing never announces it.
	Missing bool `json:"missing"`
	// Announce changes what is announced: sid, sub, acr or txn.
	Announce map[string]string `json:"announce"`
	// Revoked ends the session "before" it is announced, or "after" that; both
	// before anybody comes back.
	Revoked string `json:"revoked"`
	// Sign says who signs events, Typ what they say that they are, and Claims
	// changes what stands in them.
	Sign   Sign           `json:"sign"`
	Typ    *string        `json:"typ"`
	Claims map[string]any `json:"claims"`
	// Stolen: somebody else takes away what happens from now on.
	Stolen bool `json:"stolen"`
	// About changes the description of the events, and AboutSays is said instead
	// of it.
	About     map[string]any `json:"about"`
	AboutSays *Says          `json:"about_says"`
	// Says is what is said to a program that asks or compares.
	Says *Says `json:"says"`
}

// Compared is what a program says when it compares.
type Compared struct {
	Sessions []string `json:"sessions"`
	Accounts []string `json:"accounts"`
	// AllAccounts: there are no others.
	AllAccounts bool `json:"all_accounts"`
	// Administrators and KeptHere are nil if the program does not say it.
	Administrators []string `json:"administrators"`
	KeptHere       *int     `json:"kept_here"`
}

type watched struct {
	key   *ecdsa.PrivateKey
	epoch int64
	// stream counts them; is open: there is one.
	stream   int
	isOpen   bool
	number   int64
	waiting  []told
	tokens   map[string]bool
	sessions map[string]*session
	// signedIn counts them, also those that are over.
	signedIn int
	accounts map[string]*account
	compared Compared
	errs     map[string]string
}

type told struct {
	number  int64
	content map[string]any
}

type session struct {
	sub, acr, txn string
	redeemed      bool
	began         time.Time
	// hidden: the program is not told.
	hidden bool
	number int
}

type account struct {
	state  string
	claims *watch.Claims
	// renamed: the ID token says it, too.
	renamed bool
}

func newWatched() watched {
	return watched{
		key: newKey(), epoch: 1, tokens: map[string]bool{}, sessions: map[string]*session{},
		accounts: map[string]*account{}, errs: map[string]string{},
	}
}

// Watch gives settings of a watch that asks it.
func (p *Provider) Watch(log *slog.Logger) watch.Settings {
	return watch.Settings{Issuer: p.URL, Address: p.URL, ClientID: ClientID, ClientSecret: ClientSecret, Log: log}
}

func (p *Provider) with(f func(w *watched)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f(&p.watched)
	p.given.ring()
}

// Sessions are the names of somebody's sessions, in the order in which they
// signed in.
func (p *Provider) Sessions(sub string) (all []string) {
	p.with(func(w *watched) {
		all = slices.DeleteFunc(w.inOrder(), func(sid string) bool { return w.sessions[sid].sub != sub })
	})
	return all
}

// inOrder are all sessions, the oldest first.
func (w *watched) inOrder() []string {
	return slices.SortedFunc(maps.Keys(w.sessions), func(a, b string) int { return w.sessions[a].number - w.sessions[b].number })
}

// EndSession signs somebody out there, by [idpkit.Person.Session].
func (p *Provider) EndSession(sid string) {
	p.with(func(w *watched) { p.end(sid) })
}

// CloseAccount closes somebody's account, or lets them into this program no more.
func (p *Provider) CloseAccount(sub string) { p.turn(sub, "closed", "account-disabled") }

// OpenAccount takes that back.
func (p *Provider) OpenAccount(sub string) { p.turn(sub, "open", "account-enabled") }

// RemoveAccount removes it for good.
func (p *Provider) RemoveAccount(sub string) { p.turn(sub, "gone", "account-purged") }

func (p *Provider) turn(sub, state, event string) {
	p.with(func(w *watched) {
		one := w.accounts[sub]
		if one == nil {
			one = &account{}
			w.accounts[sub] = one
		}
		one.state = state
		if state == "gone" {
			one.claims = nil
		}
		if state != "open" {
			maps.DeleteFunc(w.sessions, func(_ string, s *session) bool { return s.sub == sub })
		}
		p.tell("risc/event-type/"+event, p.user(sub), nil)
	})
}

// Rename: somebody is called so from now on.
func (p *Provider) Rename(sub string, claims watch.Claims) {
	p.with(func(w *watched) {
		w.accounts[sub] = &account{state: "open", claims: &claims, renamed: true}
		p.tell("caep/event-type/token-claims-change", p.user(sub), map[string]any{"claims": claims})
	})
}

// SetEpoch: a higher one is an idp that came back from a backup, a lower one an
// old copy of it. It begins with 1.
func (p *Provider) SetEpoch(epoch int64) { p.with(func(w *watched) { w.epoch = epoch }) }

// CloseStream: an administrator closes it. The next comparison opens another.
func (p *Provider) CloseStream() { p.with(func(w *watched) { w.isOpen, w.waiting = false, nil }) }

// EndTokens: no token of the program is good any more. It gets a new one.
func (p *Provider) EndTokens() { p.with(func(w *watched) { clear(w.tokens) }) }

// Compared is what the program said when it compared last.
func (p *Provider) Compared() (last Compared) {
	p.with(func(w *watched) { last = w.compared })
	return last
}

// Unread is what the program could not read, by the name of the event.
func (p *Provider) Unread() (all map[string]string) {
	p.with(func(w *watched) { all = maps.Clone(w.errs) })
	return all
}

func (p *Provider) eventsKey() jose.JSONWebKey {
	return jose.JSONWebKey{Key: p.watched.key, KeyID: "e1", Algorithm: "ES256", Use: "sig"}
}

func (p *Provider) user(sub string) map[string]any {
	return map[string]any{"format": "iss_sub", "iss": p.issuer, "sub": sub}
}

func (p *Provider) of(sub, sid string) map[string]any {
	return map[string]any{"format": "complex", "user": p.user(sub), "session": map[string]string{"format": "opaque", "id": sid}}
}

// tell adds an event, if there is a stream.
func (p *Provider) tell(typ string, whom, detail map[string]any) {
	w := &p.watched
	if !w.isOpen {
		return
	}
	w.number++
	if p.switches.Events.Stolen {
		return
	}
	now := time.Now().Unix()
	event := map[string]any{"event_timestamp": now}
	maps.Copy(event, detail)
	content := map[string]any{
		"iss": p.issuer, "aud": ClientID, "iat": now, "jti": p.streamID() + "." + fmt.Sprint(w.number), "idp_number": w.number,
		"sub_id": whom, "events": map[string]any{eventTypes + typ: event},
	}
	if txn, ok := event["txn"]; ok {
		delete(event, "txn")
		content["txn"] = txn
	}
	w.waiting = append(w.waiting, told{w.number, content})
}

func (p *Provider) streamID() string { return fmt.Sprintf("stream-%d", p.watched.stream) }

func (p *Provider) end(sid string) {
	w := &p.watched
	if one := w.sessions[sid]; one != nil {
		delete(w.sessions, sid)
		p.tell("caep/event-type/session-revoked", p.of(one.sub, sid), nil)
	}
}

// signsIn begins a session for whoever comes, and says how it is called.
func (p *Provider) signsIn(q url.Values) string {
	claims := p.claims(q)
	sub, _ := claims["sub"].(string)
	acr, _ := claims["acr"].(string)
	if sub == "" {
		return ""
	}
	w, wrong := &p.watched, p.switches.Events
	if w.accounts[sub] == nil {
		text := func(name string) string { s, _ := claims[name].(string); return s }
		verified, _ := claims["email_verified"].(bool)
		w.accounts[sub] = &account{state: "open", claims: &watch.Claims{
			Name: text("name"), Username: text("preferred_username"), Email: text("email"), EmailVerified: verified, Language: text("locale"),
		}}
	}
	sid := web.Random()
	w.signedIn++
	one := &session{number: w.signedIn, sub: sub, acr: acr, txn: q.Get("nonce"), began: time.Now(), hidden: wrong.Missing}
	w.sessions[sid] = one
	said := map[string]string{"sid": sid, "sub": sub, "acr": acr, "txn": one.txn}
	maps.Copy(said, wrong.Announce)
	announce := func() {
		one.hidden = false
		p.tell("caep/event-type/session-established", p.of(said["sub"], said["sid"]), map[string]any{
			"acr": said["acr"], "amr": claims["amr"], "txn": said["txn"],
		})
	}
	if wrong.Revoked == "before" {
		p.end(sid)
	}
	switch {
	case wrong.Missing:
	case wrong.Late > 0:
		one.hidden = true
		time.AfterFunc(time.Duration(wrong.Late)*time.Millisecond, func() { p.with(func(*watched) { announce() }) })
	default:
		announce()
	}
	if wrong.Revoked == "after" {
		p.end(sid)
	}
	p.given.ring()
	return sid
}

func (p *Provider) redeemed(sid string) {
	if one := p.watched.sessions[sid]; one != nil {
		one.redeemed = true
	}
}

func (p *Provider) watch(mux *http.ServeMux) {
	at := func(path string, h func(r *http.Request) reply) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			p.answer(w, r, func() reply {
				p.mu.Lock()
				defer p.mu.Unlock()
				p.asked[r.URL.Path]++
				return h(r)
			}())
		})
	}
	at("GET "+ssfPath, p.aboutEvents)
	at("GET /events/keys", func(r *http.Request) reply {
		if wrong := p.wrong(r, nil, true); wrong != nil {
			return *wrong
		}
		return reply{status: http.StatusOK, body: map[string]any{"keys": []any{public(p.eventsKey())}}}
	})
	at("POST "+grantPath, p.grant)
	at("POST "+comparePath, p.compare)
	mux.HandleFunc("POST "+pollPath, p.poll)
}

func (p *Provider) aboutEvents(r *http.Request) reply {
	if wrong := p.wrong(r, p.switches.Events.AboutSays, true); wrong != nil {
		return *wrong
	}
	about := map[string]any{
		"spec_version": "1_0", "issuer": p.issuer, "jwks_uri": p.at + "/events/keys",
		"delivery_methods_supported": []string{"urn:ietf:rfc:8936"}, "poll_endpoint": p.at + pollPath,
		"comparison_endpoint": p.at + comparePath, "authorization_schemes": []any{map[string]string{"spec_urn": "urn:ietf:rfc:6749"}},
		"default_subjects": "ALL",
	}
	p.change(about, p.switches.Events.About)
	return reply{status: http.StatusOK, body: about}
}

func (p *Provider) grant(r *http.Request) reply {
	if wrong := p.wrong(r, nil, false); wrong != nil {
		return *wrong
	}
	header := map[string]string{"Idp-Epoch": fmt.Sprint(p.watched.epoch)}
	if r.PostFormValue("grant_type") != "client_credentials" || r.PostFormValue("scope") != "ssf.read ssf.manage" {
		return reply{status: http.StatusBadRequest, body: map[string]string{"error": "invalid_scope"}, header: header}
	}
	token := web.Random()
	p.watched.tokens[token] = true
	return reply{status: http.StatusOK, header: header, body: map[string]any{
		"access_token": token, "token_type": "Bearer", "expires_in": 600, "scope": "ssf.read ssf.manage",
	}}
}

// refused is what goes wrong before anybody looks at a question for events.
func (p *Provider) refused(r *http.Request) *reply {
	if wrong := p.wrong(r, p.switches.Events.Says, true); wrong != nil {
		return wrong
	}
	if token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); !p.watched.tokens[token] {
		return &reply{
			status: http.StatusUnauthorized, body: map[string]string{"error": "invalid_token"},
			header: map[string]string{"WWW-Authenticate": `Bearer error="invalid_token"`},
		}
	}
	return nil
}

func (p *Provider) compare(r *http.Request) reply {
	if wrong := p.refused(r); wrong != nil {
		return *wrong
	}
	w := &p.watched
	var has Compared
	must(json.NewDecoder(r.Body).Decode(&has))
	w.compared = has
	if !w.isOpen {
		w.stream++
		w.isOpen, w.number = true, 0
	}
	w.waiting = nil
	sessions, accounts := []any{}, []any{}
	for _, sid := range w.inOrder() {
		one := w.sessions[sid]
		switch {
		case one.redeemed && time.Since(one.began) > 6*time.Minute && !slices.Contains(has.Sessions, sid):
			delete(w.sessions, sid)
		case !one.hidden:
			// One that the program does not name yet is announced by this: its event
			// is thrown away above.
			said := map[string]any{"sid": sid, "sub": one.sub, "acr": one.acr, "live": true}
			if !one.redeemed || !slices.Contains(has.Sessions, sid) {
				said["live"], said["txn"] = false, one.txn
			}
			sessions = append(sessions, said)
		}
	}
	if has.AllAccounts {
		maps.DeleteFunc(w.accounts, func(sub string, _ *account) bool {
			return !slices.Contains(has.Accounts, sub) && !slices.ContainsFunc(slices.Collect(maps.Values(w.sessions)), func(s *session) bool { return s.sub == sub })
		})
	}
	for sub, one := range w.accounts {
		said := map[string]any{"sub": sub, "state": one.state}
		if one.claims != nil {
			said["claims"] = one.claims
		}
		accounts = append(accounts, said)
	}
	for _, sub := range has.Accounts {
		if w.accounts[sub] == nil {
			accounts = append(accounts, map[string]string{"sub": sub, "state": "unknown"})
		}
	}
	return reply{status: http.StatusOK, body: map[string]any{
		"stream": p.streamID(), "epoch": w.epoch, "number": w.number, "sessions": sessions, "accounts": accounts,
	}}
}

func (p *Provider) poll(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Most *int              `json:"maxEvents"`
		Now  bool              `json:"returnImmediately"`
		Ack  []string          `json:"ack"`
		Errs map[string]unread `json:"setErrs"`
	}
	err := json.NewDecoder(r.Body).Decode(&q)
	most := 100
	if q.Most != nil {
		most = *q.Most
	}
	timer := time.NewTimer(25 * time.Second)
	defer timer.Stop()
	over := false
	look := func() (*reply, chan struct{}) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if wrong := p.refused(r); wrong != nil || p.switches.Silent {
			if wrong == nil {
				wrong = &reply{}
			}
			return wrong, nil
		}
		s := &p.watched
		switch {
		case err != nil:
			return &reply{status: http.StatusBadRequest, body: map[string]string{"error": "invalid_request"}}, nil
		case !s.isOpen:
			return &reply{status: http.StatusNotFound, body: map[string]string{"error": "no_stream"}}, nil
		}
		s.waiting = slices.DeleteFunc(s.waiting, func(one told) bool {
			id := fmt.Sprintf("%s.%d", p.streamID(), one.number)
			wrong, unread := q.Errs[id]
			if unread {
				s.errs[id] = wrong.Err + ": " + wrong.Description
			}
			return unread || slices.Contains(q.Ack, id)
		})
		now := s.waiting[:min(most, len(s.waiting))]
		if len(now) == 0 && most > 0 && !q.Now && !over {
			return nil, p.given.bell
		}
		sets := map[string]string{}
		for _, one := range now {
			sets[fmt.Sprintf("%s.%d", p.streamID(), one.number)] = p.event(one)
		}
		return &reply{
			status: http.StatusOK, header: map[string]string{"Idp-Events": fmt.Sprintf("%d.%d", s.epoch, s.number)},
			body: map[string]any{"sets": sets, "moreAvailable": most > 0 && len(now) < len(s.waiting)},
		}, nil
	}
	p.mu.Lock()
	p.asked[pollPath]++
	p.mu.Unlock()
	for {
		found, bell := look()
		if found != nil {
			p.answer(w, r, *found)
			return
		}
		select {
		case <-bell:
		case <-timer.C:
			over = true
		case <-r.Context().Done():
			return
		}
	}
}

type unread struct {
	Err         string `json:"err"`
	Description string `json:"description"`
}

func (p *Provider) event(one told) string {
	wrong := p.switches.Events
	content := maps.Clone(one.content)
	p.change(content, wrong.Claims)
	typ := "secevent+jwt"
	if wrong.Typ != nil {
		typ = *wrong.Typ
	}
	return p.sign(wrong.Sign, typ, content, p.eventsKey(), p.idKey())
}

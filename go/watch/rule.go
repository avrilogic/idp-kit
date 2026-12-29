package watch

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

// What follows from what idp says, and from its silence. Nothing here asks
// anybody or looks at a clock: cases/watch.json is about this file. The contract
// is specs/002-confirmed-sign-in/contracts/http.md in jean/idp.

const (
	// format is how what is kept is written.
	format = 1

	// So many seconds after idp was heard last: a sign-in can begin, what is
	// sensitive goes on, anything does.
	forSignIn    = 60
	forSensitive = 15 * 60
	forAnything  = 24 * 60 * 60
	// clocks: a little back is the clock being set right.
	clocks = 60

	// An announced session waits so long for the callback; one that has ended is
	// known so long.
	announcedFor = 2 * 60
	endedFor     = 24 * 60 * 60

	// The program compares after so long without a complete answer, and in any
	// case so often.
	silentFor     = 60 * 60
	comparesEvery = 24 * 60 * 60
)

// What a session can be. Ended is final.
const (
	announced = "announced"
	live      = "live"
	ended     = "ended"
)

// What an account can be. Asked: the program knows it, and idp has not said yet.
const (
	open    = "open"
	closed  = "closed"
	gone    = "gone"
	unknown = "unknown"
	asked   = "asked"
)

// state is what the program knows of idp's sessions and accounts. It stands in
// the program's store like this.
type state struct {
	Format int `json:"format"`
	// Issuer and Program: whose sessions these are.
	Issuer  string `json:"issuer"`
	Program string `json:"program"`
	// Everything up to event Number of this Stream, in this Epoch of idp, is in
	// here. Epoch 0: idp has not said anything yet.
	Stream string `json:"stream"`
	Epoch  int64  `json:"epoch"`
	Number int64  `json:"number"`
	// FreshAt: up to then nothing is missing here, by our own clock.
	FreshAt    int64              `json:"fresh_at"`
	ComparedAt int64              `json:"compared_at"`
	Sessions   map[string]session `json:"sessions"`
	Accounts   map[string]account `json:"accounts"`
}

type session struct {
	State string `json:"state"`
	// Since when it is in this state, by our own clock.
	Since int64 `json:"since"`
	// Number of the event as of which idp has it.
	Number int64 `json:"number,omitempty"`
	// Sub is the account; Txn and Acr are what the callback has to bring.
	Sub string `json:"sub,omitempty"`
	Txn string `json:"txn,omitempty"`
	Acr string `json:"acr,omitempty"`
}

type account struct {
	State string `json:"state"`
	// Number of the event as of which it is like this.
	Number int64   `json:"number,omitempty"`
	Claims *Claims `json:"claims,omitempty"`
	// Done: it is gone, and the program has cleared up.
	Done bool `json:"done,omitempty"`
}

// read takes what stands in the store.
func read(text []byte) (state, error) {
	strange := errors.New("this kit cannot read it")
	var in struct{ Format int }
	if json.Unmarshal(text, &in) != nil {
		return state{}, strange
	}
	if in.Format != format {
		return state{}, fmt.Errorf("this kit does not know format %d", in.Format)
	}
	var s state
	if json.Unmarshal(text, &s) != nil {
		return state{}, strange
	}
	for _, one := range s.Sessions {
		if !slices.Contains([]string{announced, live, ended}, one.State) {
			return state{}, strange
		}
	}
	for _, one := range s.Accounts {
		if !slices.Contains([]string{open, closed, gone, unknown, asked}, one.State) {
			return state{}, strange
		}
	}
	return s.clone(), nil
}

func (s state) text() ([]byte, error) { return json.Marshal(s) }

func (s state) clone() state {
	s.Format = format
	s.Sessions, s.Accounts = maps.Clone(s.Sessions), maps.Clone(s.Accounts)
	if s.Sessions == nil {
		s.Sessions = map[string]session{}
	}
	if s.Accounts == nil {
		s.Accounts = map[string]account{}
	}
	return s
}

func (s *state) at() string { return fmt.Sprintf("%d.%d", s.Epoch, s.Number) }

// or is the state to go on with after another one was found in the store: that
// one, unless it is an older copy of ours or somebody else's. What idp said to
// this process counts for it, too.
func (s state) or(found state) state {
	switch {
	case s.Program != "" && (found.Issuer != s.Issuer || found.Program != s.Program), found.Epoch < s.Epoch:
		return s
	case found.Epoch != s.Epoch || found.Stream != s.Stream:
		return found
	case found.Number < s.Number:
		return s
	}
	found.FreshAt = max(found.FreshAt, s.FreshAt)
	return found
}

// over: more than so many seconds since then. A time that is still to come was
// written by a clock that was wrong.
func over(since, now, most int64) bool { return now-since > most || since-now > clocks }

func (s *state) heardAt(asked int64) {
	if asked > s.FreshAt || over(s.FreshAt, asked, forAnything) {
		s.FreshAt = asked
	}
}

// pass lets time go by.
func (s *state) pass(now int64) {
	for sid, one := range s.Sessions {
		switch {
		case one.State == announced && over(one.Since, now, announcedFor):
			s.end(sid, now)
		case one.State == ended && now-one.Since > endedFor:
			delete(s.Sessions, sid)
		}
	}
}

// end ends a session for good, also one that nobody has heard of yet: its
// announcement may come later.
func (s *state) end(sid string, now int64) {
	if s.Sessions[sid].State != ended {
		s.Sessions[sid] = session{State: ended, Since: now}
	}
}

// set: idp says how an account is, and with it goes what is signed in with it.
func (s *state) set(sub, state string, claims *Claims, number, now int64) {
	switch state {
	case open, unknown:
	case gone:
		claims = nil
	default:
		state = closed
	}
	s.Accounts[sub] = account{state, number, claims, state == gone && s.Accounts[sub].Done}
	if state == open {
		return
	}
	for sid, one := range s.Sessions {
		if one.Sub == sub {
			s.end(sid, now)
		}
	}
}

// ask lets the next comparison ask for an account that the program knows and we
// do not.
func (s *state) ask(sub string) {
	if _, known := s.Accounts[sub]; !known {
		s.Accounts[sub] = account{State: asked}
	}
}

// left is who is gone for good while the program has not cleared up yet, in order.
func (s *state) left() []string {
	subs := []string{}
	for sub, one := range s.Accounts {
		if one.State == gone && !one.Done {
			subs = append(subs, sub)
		}
	}
	slices.Sort(subs)
	return subs
}

// done: the program has cleared up after somebody who is gone.
func (s *state) done(sub string) {
	if one := s.Accounts[sub]; one.State == gone {
		one.Done = true
		s.Accounts[sub] = one
	}
}

// The events that this kit does something with, by the end of their address.
const (
	established = "session-established"
	revoked     = "session-revoked"
	disabled    = "account-disabled"
	enabled     = "account-enabled"
	purged      = "account-purged"
	changed     = "token-claims-change"
)

// event is one that was checked.
type event struct {
	ID     string  `json:"id"`
	Number int64   `json:"number"`
	Type   string  `json:"type"`
	Sid    string  `json:"sid"`
	Sub    string  `json:"sub"`
	Txn    string  `json:"txn"`
	Acr    string  `json:"acr"`
	Claims *Claims `json:"claims"`
}

func (s *state) apply(e event, now int64) {
	before := s.Accounts[e.Sub]
	switch e.Type {
	case established:
		if _, known := s.Sessions[e.Sid]; !known {
			s.Sessions[e.Sid] = session{State: announced, Since: now, Number: e.Number, Sub: e.Sub, Txn: e.Txn, Acr: e.Acr}
		}
	case revoked:
		s.end(e.Sid, now)
	case disabled:
		s.set(e.Sub, closed, before.Claims, e.Number, now)
	case enabled:
		s.set(e.Sub, open, before.Claims, e.Number, now)
	case purged:
		s.set(e.Sub, gone, nil, e.Number, now)
	case changed:
		if before.State == "" || before.State == asked {
			before.State = open
		}
		s.Accounts[e.Sub] = account{before.State, e.Number, e.Claims, before.Done}
	}
}

// question is when idp was asked, by our own clock, and what it was told.
type question struct {
	At     int64  `json:"at"`
	Stream string `json:"stream"`
	Number int64  `json:"number"`
	// All: idp was told every account that the program connects with it.
	All bool `json:"all"`
}

// heard is what idp answers when it is asked for events.
type heard struct {
	// Epoch and Last: the last event there is, in this answer or not.
	Epoch int64 `json:"epoch"`
	Last  int64 `json:"last"`
	// More: this answer had no room for all.
	More   bool    `json:"more"`
	Events []event `json:"events"`
	// Wrong is what cannot be read, and why.
	Wrong string `json:"wrong"`
}

// outcome is what to do after an answer. The zero one: go on.
type outcome struct {
	// Ack: idp can forget these.
	Ack []string
	// Compare is why the program has to compare.
	Compare string
	// Trouble is why nothing of the answer was taken.
	Trouble string
}

func (s *state) older(epoch, number int64) outcome {
	return outcome{Trouble: fmt.Sprintf("idp is at %d.%d, and we were at %s already: it is an older copy", epoch, number, s.at())}
}

// take takes the events of an answer.
func (s *state) take(q question, h heard, now int64) (o outcome) {
	s.pass(now)
	switch {
	case q.Stream != s.Stream:
		// Another process has compared since: idp is asked again.
		return outcome{}
	case h.Epoch < s.Epoch:
		return s.older(h.Epoch, h.Last)
	case h.Epoch > s.Epoch:
		return outcome{Compare: "idp begins anew"}
	case h.Last < q.Number:
		return outcome{Compare: "idp counts from the beginning"}
	}
	events := slices.Clone(h.Events)
	slices.SortFunc(events, func(a, b event) int { return cmp.Compare(a.Number, b.Number) })
	missing := false
	for _, e := range events {
		if e.Number > s.Number+1 {
			missing = true
			break
		}
		if e.Number == s.Number+1 {
			s.apply(e, now)
			s.Number++
		}
		o.Ack = append(o.Ack, e.ID)
	}
	switch {
	case s.Number >= h.Last:
		s.heardAt(q.At)
	case h.Wrong != "":
		o.Compare = h.Wrong
	case missing || !h.More:
		o.Compare = "the event after " + s.at() + " is missing"
	}
	return o
}

// picture is how everything is at idp, as of event Number of Stream.
type picture struct {
	Stream   string `json:"stream"`
	Epoch    int64  `json:"epoch"`
	Number   int64  `json:"number"`
	Sessions []struct {
		Sid  string `json:"sid"`
		Sub  string `json:"sub"`
		Acr  string `json:"acr"`
		Txn  string `json:"txn"`
		Live bool   `json:"live"`
	} `json:"sessions"`
	Accounts []pictured `json:"accounts"`
}

type pictured struct {
	Sub    string  `json:"sub"`
	State  string  `json:"state"`
	Claims *Claims `json:"claims"`
}

// see takes a picture over.
func (s *state) see(q question, p picture, now int64) outcome {
	s.pass(now)
	same := p.Epoch == s.Epoch && p.Stream == s.Stream
	switch {
	case p.Epoch < s.Epoch, same && q.Stream == s.Stream && p.Number < q.Number:
		return s.older(p.Epoch, p.Number)
	case !same && q.Stream != s.Stream:
		return outcome{Compare: "another process of this program has compared, too"}
	}
	// What is newer than the picture is not judged by it.
	judged := func(number int64) bool { return !same || number <= p.Number }
	there, goesOn, named := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, one := range p.Sessions {
		there[one.Sid] = true
		ours, known := s.Sessions[one.Sid]
		switch {
		case known && ours.State != ended && !same:
			ours.Number = p.Number
			s.Sessions[one.Sid] = ours
		case !known && !one.Live:
			s.Sessions[one.Sid] = session{State: announced, Since: now, Number: p.Number, Sub: one.Sub, Txn: one.Txn, Acr: one.Acr}
		}
	}
	for sid, one := range s.Sessions {
		if !there[sid] && judged(one.Number) {
			s.end(sid, now)
		} else if one.State != ended {
			goesOn[one.Sub] = true
		}
	}
	for _, one := range p.Accounts {
		named[one.Sub] = true
		ours := s.Accounts[one.Sub]
		if !judged(ours.Number) {
			continue
		}
		claims := one.Claims
		if claims == nil {
			claims = ours.Claims
		}
		s.set(one.Sub, one.State, claims, p.Number, now)
	}
	if q.All {
		// Whom the program did not tell and idp does not name is not connected any
		// more.
		maps.DeleteFunc(s.Accounts, func(sub string, one account) bool {
			return !named[sub] && !goesOn[sub] && one.State != asked && judged(one.Number)
		})
	}
	if !same || p.Number > s.Number {
		s.Number = p.Number
	}
	s.Epoch, s.Stream, s.ComparedAt = p.Epoch, p.Stream, q.At
	s.heardAt(q.At)
	return outcome{}
}

// said is what the program knows itself. Nil: it does not say.
type said struct {
	Accounts       []string `json:"accounts"`
	Administrators []string `json:"administrators"`
	KeptHere       *int     `json:"kept_here"`
}

// holds is what the program tells idp when it compares: a session that is not
// among them ends there, too, and with All an account is forgotten.
type holds struct {
	Sessions       []string `json:"sessions"`
	Accounts       []string `json:"accounts"`
	All            bool     `json:"all_accounts,omitempty"`
	Administrators []string `json:"administrators,omitzero"`
	KeptHere       *int     `json:"kept_here,omitempty"`
}

func (s *state) holds(program said) holds {
	h := holds{
		Sessions: []string{}, All: program.Accounts != nil,
		Administrators: each(program.Administrators), KeptHere: program.KeptHere,
	}
	accounts := slices.Clone(program.Accounts)
	for sub, one := range s.Accounts {
		if !h.All || one.State == asked {
			accounts = append(accounts, sub)
		}
	}
	for sid, one := range s.Sessions {
		if one.State != ended {
			h.Sessions = append(h.Sessions, sid)
			accounts = append(accounts, one.Sub)
		}
	}
	slices.Sort(h.Sessions)
	h.Accounts = each(append([]string{}, accounts...))
	return h
}

// each is everybody once, in order.
func each(subs []string) []string {
	subs = slices.DeleteFunc(slices.Clone(subs), func(sub string) bool { return sub == "" })
	slices.Sort(subs)
	return slices.Compact(subs)
}

// due: it is time to compare, though nothing is missing.
func (s *state) due(now int64) bool {
	for _, one := range s.Accounts {
		if one.State == asked {
			return true
		}
	}
	return over(s.FreshAt, now, silentFor) || over(s.ComparedAt, now, comparesEvery)
}

// callback is who came back, by the ID token.
type callback struct {
	// Txn is the nonce of the trip.
	Txn    string `json:"txn"`
	Sid    string `json:"sid"`
	Sub    string `json:"sub"`
	Acr    string `json:"acr"`
	Claims Claims `json:"claims"`
}

// verdict about a callback.
type verdict string

const (
	yes verdict = "yes"
	// no is final.
	no verdict = "no"
	// later: maybe in a moment.
	later verdict = "later"
	// away: only if idp is heard again.
	away verdict = "away"
)

// confirm makes a session live that idp has announced, and says why not.
func (s *state) confirm(c callback, now int64) (verdict, string) {
	s.pass(now)
	ours, known := s.Sessions[c.Sid]
	who := s.Accounts[c.Sub]
	differs := func(what string) (verdict, string) {
		s.end(c.Sid, now)
		return no, "idp has announced " + what
	}
	switch {
	case c.Txn == "" || c.Sid == "":
		return no, "the ID token does not name its session"
	case ours.State == ended:
		return no, "this session was over before it began"
	case ours.State == live:
		return no, "this session has begun already"
	case known && ours.Txn != c.Txn:
		return differs("this session for another sign-in")
	case known && ours.Sub != c.Sub:
		return differs("somebody else for this sign-in")
	case known && ours.Acr != c.Acr:
		return differs(fmt.Sprintf("that they signed in with %q, not with %q", web.Clean(ours.Acr), web.Clean(c.Acr)))
	case !known:
		for sid, one := range s.Sessions {
			if one.State == announced && one.Txn == c.Txn {
				s.end(sid, now)
				return differs("another session for this sign-in")
			}
		}
	}
	switch {
	case over(s.FreshAt, now, forSignIn):
		return away, "idp was not heard for too long"
	case !known:
		return later, "idp has not announced this sign-in"
	case who.State == closed || who.State == gone || who.State == unknown:
		return later, "the account is closed"
	}
	s.Sessions[c.Sid] = session{State: live, Since: now, Number: ours.Number, Sub: ours.Sub}
	if who.State != open || who.Claims == nil {
		claims := c.Claims
		s.Accounts[c.Sub] = account{State: open, Number: max(who.Number, ours.Number), Claims: &claims}
	}
	return yes, ""
}

// goes on, by the age of what we know.
func (s *state) goes(now int64) Standing {
	if over(s.FreshAt, now, forAnything) {
		return Standing{Is: Rests}
	}
	return Standing{Is: Goes, Sensitive: !over(s.FreshAt, now, forSensitive)}
}

// session says how one stands. Not known: maybe another process knows it.
func (s *state) session(sid string, now int64) (is Standing, known bool) {
	switch one := s.Sessions[sid]; {
	case one.State == live:
		return s.goes(now), true
	case one.State == ended:
		return Standing{Is: Over}, true
	case s.Epoch == 0:
		return Standing{Is: Rests}, false
	}
	return Standing{Is: Over}, false
}

// account does the same for one.
func (s *state) account(sub string, now int64) (is Standing, known bool) {
	switch one, known := s.Accounts[sub]; {
	case one.State == open:
		return s.goes(now), true
	case one.State == asked:
		return Standing{Is: Rests}, true
	case known:
		return Standing{Is: Closed}, true
	}
	return Standing{Is: Rests}, false
}

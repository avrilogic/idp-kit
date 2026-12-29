// Package watch makes sure that signed in means signed in at idp: a sign-in
// counts only if idp announces it to the program itself, and whoever is signed
// out there is out here within a second or two.
//
//	// Beside the guard, over the same connection. The store is one text more in
//	// the program's database.
//	w, err := watch.With(ctx, idp, watch.Program{}, store, log)
//
//	// In the callback, after Finish and before the program begins a session.
//	if err := w.Confirm(ctx, trip, person); err != nil {
//		// An *idpkit.Refusal, as from Finish: nobody is signed in.
//	}
//	// Keep person.Session with the session.
//
//	// At each request of such a session.
//	switch w.Session(ctx, sid).Is {
//	case watch.Goes:
//	case watch.Rests: // idp is away for more than a day: not now, but keep it
//	case watch.Over: // forget it, they sign in again
//	}
//
// It asks idp by itself, one question after the other, and never waits for idp
// when it is asked, except in Confirm.
package watch

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	idpkit "code.jeanavril.com/jean/idp-kit/go"
	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

// Settings say how the program reaches idp, if it is not connected by
// [idpkit.Idp].
type Settings struct {
	// Issuer is idp's public address, as it stands in tokens and events.
	Issuer string
	// Address is idp's internal one, https://idp.internal:8861. The public one
	// does not answer.
	Address string
	// ClientID and ClientSecret are the program's name and password at idp, as
	// for signing in.
	ClientID     string
	ClientSecret idpkit.Secret
	// CA is the certificate of idp's own CA, as PEM. Then no other is believed.
	// Empty: those of the system.
	CA []byte
	// Log is where lines go; nil: slog.Default().
	Log *slog.Logger
}

// Program says what only the program itself knows, for the comparison with idp:
// once a day, and soon after [Watch.Changed]. Each function may be nil, then the
// program does not say it. If one fails, nothing is compared, and it is tried
// again.
type Program struct {
	// Accounts are all that the program connects with idp, by Person.Subject. Whom
	// it leaves out, idp forgets here, and so does the watch: say everybody or
	// nothing. Whoever is signed in is never left out.
	Accounts func(context.Context) ([]string, error)
	// Administrators are those of them who administer something in the program.
	// They have to sign in with a second factor. For programs whose rights do not
	// come from idp.
	Administrators func(context.Context) ([]string, error)
	// KeptHere is how many accounts the program keeps itself.
	KeptHere func(context.Context) (int, error)
	// Gone: the account sub is gone at idp, for good. The program deletes or
	// empties what it has of the person, and separates the account; nil once
	// nothing is left to do. Nothing brings them back afterwards, so do it in one
	// transaction, and do nothing if nobody is found: several processes may be told,
	// and one of them more than once.
	//
	// Only this one says something is over that can never go on. [Closed] can
	// change.
	//
	// If it fails, it is told again, after ten minutes at most, and also after a
	// restart. That holds nothing else up.
	Gone func(ctx context.Context, sub string) error
}

func (p Program) says(ctx context.Context) (s said, err error) {
	for _, one := range []struct {
		ask  func(context.Context) ([]string, error)
		what string
		into *[]string
	}{{p.Accounts, "accounts", &s.Accounts}, {p.Administrators, "administrators", &s.Administrators}} {
		if one.ask == nil {
			continue
		}
		subs, err := one.ask(ctx)
		if err != nil {
			return said{}, fmt.Errorf("the program cannot say its %s: %s", one.what, web.Clean(err.Error()))
		}
		*one.into = append([]string{}, subs...)
	}
	if p.KeptHere != nil {
		many, err := p.KeptHere(ctx)
		if err != nil {
			return said{}, fmt.Errorf("the program cannot say how many accounts it keeps: %s", web.Clean(err.Error()))
		}
		s.KeptHere = &many
	}
	return s, nil
}

// Is says whether something goes on.
type Is string

const (
	// Goes: it does.
	Goes Is = "goes"
	// Rests: not now, because idp was not heard for more than a day. Keep it: it
	// goes on by itself when idp is back.
	Rests Is = "rests"
	// Over: this session has ended, for good.
	Over Is = "over"
	// Closed: nothing of this account goes on here. That can change; whether it is
	// for good, Program.Gone is told.
	Closed Is = "closed"
)

// Standing is how a session or an account stands at this moment.
type Standing struct {
	Is Is
	// Sensitive: what is sensitive goes on, too. Not, if idp was not heard for a
	// quarter of an hour.
	Sensitive bool
}

// Claims are what idp shows of an account, by the scopes that the program asked
// for. What is empty is empty there, or not for this program.
type Claims struct {
	Name          string `json:"name,omitempty"`
	Username      string `json:"preferred_username,omitempty"`
	Email         string `json:"email,omitempty"`
	EmailVerified bool   `json:"email_verified,omitempty"`
	// Language is what they read, such as "de" or "pt-BR".
	Language string `json:"locale,omitempty"`
}

func (c *Claims) clean() *Claims {
	if c == nil {
		return nil
	}
	return &Claims{web.Clean(c.Name), web.Clean(c.Username), web.Clean(c.Email), c.EmailVerified, web.Clean(c.Language)}
}

// State is where the watch stands, for a page for administrators.
type State struct {
	// Connected: there is a way to idp. Without one nobody signs in with it.
	Connected bool
	// FreshAt: up to then nothing is missing here, in seconds since 1970. 0: idp
	// was not heard yet.
	FreshAt int64
	// Number is the one of the last event that was taken.
	Number int64
	// Trouble is why idp cannot be heard at the moment. Parts of it come from
	// outside.
	Trouble string
}

// times are others in tests.
type times struct {
	// confirm: so long a callback waits for idp's announcement.
	confirm time.Duration
	clock   func() int64
}

var usual = times{confirm: 5 * time.Second}

const (
	// While a callback waits, it looks into the store so often: another process
	// may have taken the announcement.
	looksFor = 300 * time.Millisecond
	// And so often everybody does, for what others have taken.
	looks = time.Second
)

// Watch knows which sessions and accounts of idp go on.
type Watch struct {
	times
	log     *slog.Logger
	ways    *web.Ways
	kept    *keeper
	program Program
	// look: somebody waits for a sign-in. asks: for an account that idp has to be
	// asked for.
	look, asks chan struct{}
	// changed: the program says something else than when it compared last.
	changed atomic.Bool

	mu      sync.Mutex
	trouble string
}

// With takes what was kept, and goes on asking idp for what is new, until ctx
// ends: over the connection of [idpkit.Idp], as soon as there is one. It does not
// wait for idp.
//
// The store is one text, as for the connection, but another one. Several
// processes of a program share it.
//
// The error: a store that cannot be read.
func With(ctx context.Context, idp *idpkit.Idp, program Program, store idpkit.KeyStore, log *slog.Logger) (*Watch, error) {
	return by(ctx, idp.Ways(), program, store, log, usual)
}

// Start does the same for a program whose settings somebody carried to it.
func Start(ctx context.Context, s Settings, program Program, store idpkit.KeyStore) (*Watch, error) {
	return start(ctx, s, program, store, usual)
}

func start(ctx context.Context, s Settings, program Program, store idpkit.KeyStore, t times) (*Watch, error) {
	if err := web.Fits("issuer", s.Issuer); err != nil {
		return nil, err
	}
	ways, err := web.Fixed(s.Address, s.ClientID, string(s.ClientSecret), s.CA, strings.TrimRight(s.Issuer, "/"))
	if err != nil {
		return nil, err
	}
	return by(ctx, ways, program, store, s.Log, t)
}

func by(ctx context.Context, ways *web.Ways, program Program, store idpkit.KeyStore, log *slog.Logger, t times) (*Watch, error) {
	if log == nil {
		log = slog.Default()
	}
	if t.clock == nil {
		t.clock = ways.Clock
	}
	kept, err := newKeeper(ctx, store, log)
	if err != nil {
		return nil, err
	}
	w := &Watch{
		times: t, log: log, ways: ways, kept: kept, program: program,
		look: make(chan struct{}, 1), asks: make(chan struct{}, 1),
	}
	go (&link{Watch: w}).run(ctx)
	go w.lookAround(ctx)
	if program.Gone != nil {
		go w.clearUp(ctx)
	}
	return w, nil
}

// lookAround sees what other processes of the program have written, that time has
// passed, and that the program has something to say.
func (w *Watch) lookAround(ctx context.Context) {
	rested := false
	for ctx.Err() == nil {
		sleep(ctx, looks, nil)
		if w.ways.Now() != nil {
			// Whoever has to write into it says that it does not work.
			_ = w.kept.refresh(ctx)
		}
		s, _ := w.kept.now()
		if rests := s.goes(w.clock()).Is == Rests; rests != rested {
			rested = rests
			w.kept.ring()
		}
		if w.changed.Load() {
			ring(w.asks)
		}
	}
}

func ring(bell chan struct{}) {
	select {
	case bell <- struct{}{}:
	default: // it rings already
	}
}

func refuse(kind idpkit.Kind, reason string) error {
	return &idpkit.Refusal{Kind: kind, Reason: reason}
}

// Confirm is the second leg of a sign-in: idp has told this program itself that
// person signed in on this trip. It waits up to five seconds for that. Then the
// session at idp counts, and the program can begin one of its own with
// Person.Session.
//
// Call it after [idpkit.Provider.Finish], also for a trip of
// [idpkit.Provider.Prove]. Every error is an [idpkit.Refusal], and nobody is
// signed in: Unconfirmed, or Unavailable if idp was not heard for a minute.
func (w *Watch) Confirm(ctx context.Context, trip idpkit.Trip, person idpkit.Person) error {
	c := callback{
		Txn: trip.Nonce, Sid: person.Session, Sub: person.Subject, Acr: person.SignedIn.Strength,
		Claims: Claims{person.Name, person.Username, person.Email, person.Email != "", person.Language},
	}
	over := time.After(w.confirm)
	for last := false; ; {
		_, bell := w.kept.now()
		var says verdict
		var why string
		err := w.kept.change(ctx, func(s *state) { says, why = s.confirm(c, w.clock()) })
		switch {
		case err != nil:
			return refuse(idpkit.Unavailable, err.Error())
		case says == yes:
			return nil
		case says == away && last:
			return refuse(idpkit.Unavailable, why)
		case says == no || last:
			return refuse(idpkit.Unconfirmed, why)
		}
		ring(w.look)
		select {
		case <-bell:
		case <-time.After(looksFor):
		case <-over:
			last = true
		case <-ctx.Done():
			last = true
		}
		if err := w.kept.refresh(ctx); err != nil {
			return refuse(idpkit.Unavailable, err.Error())
		}
	}
}

// Session says how a session stands that began with Confirm, by the name of the
// one at idp. Ask it at each request.
//
// If this process does not know it, it looks into the store once: another one
// may have confirmed it a moment ago.
func (w *Watch) Session(ctx context.Context, sid string) Standing {
	return w.stands(ctx, func(s *state) (Standing, bool) { return s.session(sid, w.clock()) })
}

// Account says the same for what an account does without a session of idp's: API
// keys, agents, a session that began with the program's own password. sub is
// Person.Subject.
//
// One that the program knows and the watch does not rests until idp has said how
// it stands, which it is asked at once.
func (w *Watch) Account(ctx context.Context, sub string) Standing {
	look := func(s *state) (Standing, bool) { return s.account(sub, w.clock()) }
	is := w.stands(ctx, look)
	if s, _ := w.kept.now(); is.Is == Rests && sub != "" {
		if _, known := s.Accounts[sub]; !known {
			_ = w.kept.change(ctx, func(s *state) { s.ask(sub) }) // else the next time
			ring(w.asks)
		}
	}
	return is
}

func (w *Watch) stands(ctx context.Context, look func(*state) (Standing, bool)) Standing {
	s, _ := w.kept.now()
	is, known := look(&s)
	if known {
		return is
	}
	if w.kept.refresh(ctx) != nil {
		return Standing{Is: Rests}
	}
	s, _ = w.kept.now()
	is, _ = look(&s)
	return is
}

// SessionEnds waits until this session does not go on any more, and says how it
// stands then. For what stays open: a WebSocket, a stream of events. If it still
// goes, ctx has ended.
func (w *Watch) SessionEnds(ctx context.Context, sid string) Standing {
	return w.ends(ctx, func() Standing { return w.Session(ctx, sid) })
}

// AccountEnds does the same for an account.
func (w *Watch) AccountEnds(ctx context.Context, sub string) Standing {
	return w.ends(ctx, func() Standing { return w.Account(ctx, sub) })
}

func (w *Watch) ends(ctx context.Context, look func() Standing) Standing {
	for {
		_, bell := w.kept.now()
		is := look()
		if is.Is != Goes || ctx.Err() != nil {
			return is
		}
		select {
		case <-bell:
		case <-ctx.Done():
			return is
		}
	}
}

// Forget says that a session has ended here: somebody signed out in the program.
// idp ends its own with the next comparison, a day later at most, or soon after
// [Watch.Changed].
//
// The error: the store cannot be written. Then the session still goes on.
func (w *Watch) Forget(ctx context.Context, sid string) error {
	return w.kept.change(ctx, func(s *state) { s.end(sid, w.clock()) })
}

// Changed says that [Program] says something else than before: an account was
// connected or separated, or somebody administers something or no more. The watch
// compares within a second or two, once for all changes until then. It returns at
// once.
func (w *Watch) Changed() { w.changed.Store(true) }

// Claims are what idp said last about an account. Nil: nothing yet.
func (w *Watch) Claims(sub string) *Claims {
	s, _ := w.kept.now()
	if c := s.Accounts[sub].Claims; c != nil {
		one := *c
		return &one
	}
	return nil
}

// State is where the watch stands.
func (w *Watch) State() State {
	s, _ := w.kept.now()
	w.mu.Lock()
	defer w.mu.Unlock()
	return State{Connected: w.ways.Now() != nil, FreshAt: s.FreshAt, Number: s.Number, Trouble: w.trouble}
}

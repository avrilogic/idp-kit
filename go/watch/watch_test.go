package watch_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	idpkit "code.jeanavril.com/jean/idp-kit/go"
	"code.jeanavril.com/jean/idp-kit/go/oidctest"
	"code.jeanavril.com/jean/idp-kit/go/watch"
)

// A program that watches, against the provider for tests.

const back = "http://localhost/back"

// lines keeps what is logged.
type lines struct {
	mu  sync.Mutex
	all []string
}

func (l *lines) Enabled(context.Context, slog.Level) bool { return true }
func (l *lines) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *lines) WithGroup(string) slog.Handler            { return l }
func (l *lines) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.all = append(l.all, r.Message)
	return nil
}

func (l *lines) with(start string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	some := []string{}
	for _, line := range l.all {
		if strings.HasPrefix(line, start) {
			some = append(some, line)
		}
	}
	return some
}

func (l *lines) waitFor(t *testing.T, start string) {
	t.Helper()
	until(t, func() string { return fmt.Sprintf("%q is not in %q", start, l.with("")) }, func() bool { return len(l.with(start)) > 0 })
}

func until(t *testing.T, what func() string, met func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !met(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal(what())
		}
	}
}

// row is the program's store.
type row struct {
	mu   sync.Mutex
	text []byte
}

func (r *row) Load(context.Context) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.text, nil
}

func (r *row) Swap(_ context.Context, before, after []byte) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !bytes.Equal(r.text, before) {
		return false, nil
	}
	r.text = after
	return true, nil
}

// program is one process of a program, with its provider.
type program struct {
	*watch.Watch
	t      *testing.T
	there  *oidctest.Provider
	signIn *idpkit.Provider
	log    *lines
	// later: so many seconds have passed.
	later atomic.Int64
	stop  context.CancelFunc
}

func provider(t *testing.T, s oidctest.Switches) *oidctest.Provider {
	t.Helper()
	there := oidctest.New()
	t.Cleanup(there.Close)
	there.Set(s)
	return there
}

func begin(t *testing.T, there *oidctest.Provider, store idpkit.KeyStore, later int64, change func(*watch.Settings)) *program {
	t.Helper()
	return beginWith(t, there, watch.Program{}, store, later, change)
}

func beginWith(t *testing.T, there *oidctest.Provider, says watch.Program, store idpkit.KeyStore, later int64, change func(*watch.Settings)) *program {
	t.Helper()
	p := &program{t: t, there: there, log: &lines{}}
	p.later.Store(later)
	var err error
	if p.signIn, err = idpkit.New(there.Settings(back)); err != nil {
		t.Fatal(err)
	}
	s := there.Watch(slog.New(p.log))
	if change != nil {
		change(&s)
	}
	var ctx context.Context
	ctx, p.stop = context.WithCancel(t.Context())
	clock := func() int64 { return time.Now().Unix() + p.later.Load() }
	if p.Watch, err = watch.StartWith(ctx, s, says, store, 1200*time.Millisecond, clock); err != nil {
		t.Fatal(err)
	}
	return p
}

// started is one that idp has told everything.
func started(t *testing.T, there *oidctest.Provider, store idpkit.KeyStore) *program {
	t.Helper()
	p := begin(t, there, store, 0, nil)
	p.log.waitFor(t, "sessions are compared with idp")
	return p
}

// comes is a sign-in up to the second leg.
func (p *program) comes(ctx context.Context) (idpkit.Trip, idpkit.Person, error) {
	address, trip, err := p.signIn.Begin(ctx, idpkit.SignIn)
	if err != nil {
		return trip, idpkit.Person{}, err
	}
	who, err := p.signIn.Finish(ctx, trip, p.there.Visit(address))
	return trip, who, err
}

// A comparison takes the announcement away that a callback may be waiting for,
// so what idp says there counts as one.
func TestComparedMeanwhile(t *testing.T) {
	there := provider(t, oidctest.Switches{})
	signIn, err := idpkit.New(there.Settings(back))
	if err != nil {
		t.Fatal(err)
	}
	early := &program{t: t, there: there, signIn: signIn}
	trip, who, err := early.comes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	p := started(t, there, &row{})
	if err := p.Confirm(t.Context(), trip, who); err != nil {
		t.Fatalf("%v; %q", err, p.log.with(""))
	}
	p.is(who.Session, watch.Standing{Is: watch.Goes, Sensitive: true})
}

func (p *program) signs() idpkit.Person {
	p.t.Helper()
	trip, who, err := p.comes(p.t.Context())
	if err == nil {
		err = p.Confirm(p.t.Context(), trip, who)
	}
	if err != nil {
		p.t.Fatalf("%v; %q", err, p.log.with(""))
	}
	p.is(who.Session, watch.Standing{Is: watch.Goes, Sensitive: true})
	return who
}

func (p *program) is(sid string, want watch.Standing) {
	p.t.Helper()
	if got := p.Session(p.t.Context(), sid); got != want {
		p.t.Errorf("the session: %+v, want %+v; %q", got, want, p.log.with(""))
	}
}

func (p *program) becomes(sid string, want watch.Is) {
	p.t.Helper()
	until(p.t, func() string { return fmt.Sprintf("it does not become %s: %q", want, p.log.with("")) },
		func() bool { return p.Session(p.t.Context(), sid).Is == want })
}

// refused checks what a refusal says; an empty reason is any.
func refused(t *testing.T, err error, kind, reason string) {
	t.Helper()
	got, why := "ok", ""
	if r, ok := errors.AsType[*idpkit.Refusal](err); ok {
		got, why = string(r.Kind), r.Reason
	} else if err != nil {
		t.Errorf("%v is no refusal", err)
	}
	if got != kind || why != reason {
		t.Errorf("%s, %q, want %s, %q", got, why, kind, reason)
	}
}

type file struct {
	SignIns []struct {
		Says     string
		Switches oidctest.Switches
		Want     string
		Reason   string
	} `json:"sign_ins"`
	Events []struct {
		Says     string
		Switches oidctest.Switches
		Err, Why string
	}
	Answers []struct {
		Says     string
		Switches oidctest.Switches
		Log      string
	}
}

func cases(t *testing.T) (f file) {
	t.Helper()
	raw, err := os.ReadFile("../../cases/watch.json")
	if err == nil {
		err = json.Unmarshal(raw, &f)
	}
	if err != nil || len(f.SignIns) == 0 || len(f.Events) == 0 || len(f.Answers) == 0 {
		t.Fatal(err)
	}
	return f
}

func TestSignIns(t *testing.T) {
	for _, c := range cases(t).SignIns {
		t.Run(c.Says, func(t *testing.T) {
			t.Parallel()
			p := started(t, provider(t, c.Switches), &row{})
			trip, who, err := p.comes(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			refused(t, p.Confirm(t.Context(), trip, who), c.Want, c.Reason)
			if got := p.Session(t.Context(), who.Session).Is; (got == watch.Goes) != (c.Want == "ok") {
				t.Errorf("then the session %s", got)
			}
			// It counts once.
			if c.Want == "ok" {
				refused(t, p.Confirm(t.Context(), trip, who), "unconfirmed", "this session has begun already")
			}
		})
	}
}

func TestEvents(t *testing.T) {
	for _, c := range cases(t).Events {
		t.Run(c.Says, func(t *testing.T) {
			t.Parallel()
			there := provider(t, oidctest.Switches{})
			p := started(t, there, &row{})
			who := p.signs()
			there.Set(c.Switches)
			there.EndSession(who.Session)
			p.becomes(who.Session, watch.Over)
			said, lines := there.Unread(), p.log.with("comparing sessions with idp: ")
			if c.Err == "" {
				if len(said) != 0 || len(lines) != 0 {
					t.Errorf("idp hears %q, and the log says %q", said, lines)
				}
				return
			}
			if want := c.Err + ": " + c.Why; said["stream-1.2"] != want {
				t.Errorf("idp hears %q, not %q", said, want)
			}
			if want := "comparing sessions with idp: event stream-1.2 cannot be read: " + c.Why; len(lines) != 1 || lines[0] != want {
				t.Errorf("the log says %q, not %q", lines, want)
			}
		})
	}
}

func TestAnswers(t *testing.T) {
	for _, c := range cases(t).Answers {
		t.Run(c.Says, func(t *testing.T) {
			t.Parallel()
			there := provider(t, c.Switches)
			p := begin(t, there, &row{}, 0, nil)
			want := strings.ReplaceAll(c.Log, "{at}", there.URL)
			p.log.waitFor(t, want)
			if s := p.State(); !s.Connected || s.FreshAt != 0 || "no news about sessions: "+s.Trouble != want {
				t.Errorf("%+v", s)
			}
			there.Set(oidctest.Switches{})
			p.log.waitFor(t, "idp answers about sessions")
			if s := p.State(); s.FreshAt == 0 || s.Trouble != "" {
				t.Errorf("%+v", s)
			}
			p.signs()
		})
	}
}

// What stays open hears of it at once.
func TestOpenConnections(t *testing.T) {
	t.Parallel()
	there := provider(t, oidctest.Switches{})
	p := started(t, there, &row{})
	who, other := p.signs(), p.signs()
	session, account := make(chan watch.Standing, 1), make(chan watch.Standing, 1)
	go func() { session <- p.SessionEnds(t.Context(), who.Session) }()
	go func() { account <- p.AccountEnds(t.Context(), who.Subject) }()

	short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if is := p.SessionEnds(short, who.Session); is.Is != watch.Goes {
		t.Errorf("nothing has ended, and it is %+v", is)
	}
	began := time.Now()
	there.EndSession(who.Session)
	if is := <-session; is.Is != watch.Over || time.Since(began) > 2*time.Second {
		t.Errorf("%+v after %s", is, time.Since(began))
	}
	p.is(other.Session, watch.Standing{Is: watch.Goes, Sensitive: true})
	there.CloseAccount(who.Subject)
	if is := <-account; is.Is != watch.Closed {
		t.Errorf("%+v", is)
	}
	p.is(other.Session, watch.Standing{Is: watch.Over})
}

// Without news for a day a stream does not stay open either.
func TestAnOpenConnectionRests(t *testing.T) {
	t.Parallel()
	there := provider(t, oidctest.Switches{})
	p := started(t, there, &row{})
	who := p.signs()
	there.Set(oidctest.Switches{Down: true})
	p.log.waitFor(t, "no news about sessions")
	is := make(chan watch.Standing, 1)
	go func() { is <- p.SessionEnds(t.Context(), who.Session) }()
	p.later.Store(25 * 60 * 60)
	if is := <-is; is.Is != watch.Rests {
		t.Errorf("%+v", is)
	}
	// It goes on by itself.
	there.Set(oidctest.Switches{})
	p.becomes(who.Session, watch.Goes)
}

func TestIdpIsAway(t *testing.T) {
	t.Parallel()
	there := provider(t, oidctest.Switches{})
	p := started(t, there, &row{})
	who := p.signs()
	trip, late, err := p.comes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	there.Set(oidctest.Switches{Silent: true})
	p.later.Store(90)
	refused(t, p.Confirm(t.Context(), trip, late), "unavailable", "idp was not heard for too long")
	p.is(who.Session, watch.Standing{Is: watch.Goes, Sensitive: true})
	p.later.Store(20 * 60)
	p.is(who.Session, watch.Standing{Is: watch.Goes})
	if is := p.Account(t.Context(), who.Subject); is != (watch.Standing{Is: watch.Goes}) {
		t.Errorf("the account: %+v", is)
	}
	p.later.Store(25 * 60 * 60)
	p.is(who.Session, watch.Standing{Is: watch.Rests})
}

// Somebody else takes events away.
func TestAGap(t *testing.T) {
	t.Parallel()
	there := provider(t, oidctest.Switches{})
	p := started(t, there, &row{})
	who, next, other := p.signs(), p.signs(), p.signs()
	there.Set(oidctest.Switches{Events: oidctest.Events{Stolen: true}})
	there.EndSession(who.Session)
	there.Set(oidctest.Switches{})
	there.EndSession(next.Session)
	p.becomes(who.Session, watch.Over)
	p.log.waitFor(t, "comparing sessions with idp: the event after 1.3 is missing")
	p.is(next.Session, watch.Standing{Is: watch.Over})
	p.is(other.Session, watch.Standing{Is: watch.Goes, Sensitive: true})
	p.signs()
}

func TestEpochs(t *testing.T) {
	t.Parallel()
	there := provider(t, oidctest.Switches{})
	there.SetEpoch(5)
	p := started(t, there, &row{})
	who := p.signs()
	there.SetEpoch(6)
	there.EndSession(who.Session)
	p.becomes(who.Session, watch.Over)
	p.log.waitFor(t, "comparing sessions with idp: idp begins anew")
	p.log.waitFor(t, "sessions are compared with idp, as of 6.2")

	// An old copy says nothing that counts.
	who = p.signs()
	there.SetEpoch(5)
	there.EndSession(who.Session)
	p.log.waitFor(t, "no news about sessions: idp is at 5.4, and we were at 6.3 already: it is an older copy")
	p.is(who.Session, watch.Standing{Is: watch.Goes, Sensitive: true})
	there.SetEpoch(6)
	p.becomes(who.Session, watch.Over)
	p.signs()
}

func TestStreamsAndTokensEnd(t *testing.T) {
	t.Parallel()
	there := provider(t, oidctest.Switches{})
	p := started(t, there, &row{})
	who, here := p.signs(), p.signs()
	there.EndTokens()
	next := p.signs()
	if got, said := there.Asked("/oauth/token"), p.log.with(""); got != 2 || len(said) != 1 {
		t.Errorf("%d tokens; %q", got, said)
	}
	// Signed out in the program: idp hears it when they compare.
	if err := p.Forget(t.Context(), here.Session); err != nil {
		t.Fatal(err)
	}
	p.is(here.Session, watch.Standing{Is: watch.Over})
	there.CloseStream()
	p.log.waitFor(t, "comparing sessions with idp: idp has no events for this program")
	p.log.waitFor(t, "sessions are compared with idp, as of 1.0")
	if has := there.Compared(); len(has.Sessions) != 2 || strings.Contains(fmt.Sprint(has), here.Session) || fmt.Sprint(has.Accounts) != "[sub-1]" {
		t.Errorf("idp is told %+v", has)
	}
	p.is(next.Session, watch.Standing{Is: watch.Goes, Sensitive: true})
	p.is(here.Session, watch.Standing{Is: watch.Over})
	there.EndSession(who.Session)
	p.becomes(who.Session, watch.Over)
}

// What ended while the program was not there is gone before anything goes on.
func TestARestart(t *testing.T) {
	t.Parallel()
	there, store := provider(t, oidctest.Switches{}), &row{}
	p := started(t, there, store)
	gone, stays := p.signs(), p.signs()
	p.stop()
	there.EndSession(gone.Session)

	// A quarter of an hour, and idp is away: they go on, as the time that was kept
	// allows.
	there.Set(oidctest.Switches{Down: true})
	p = begin(t, there, store, 20*60, nil)
	p.is(gone.Session, watch.Standing{Is: watch.Goes})
	p.stop()

	// A day: nothing goes on before idp has said how it is.
	there.Set(oidctest.Switches{Slow: 200})
	p = begin(t, there, store, 25*60*60, nil)
	p.is(gone.Session, watch.Standing{Is: watch.Rests})
	p.is(stays.Session, watch.Standing{Is: watch.Rests})
	for p.Session(t.Context(), stays.Session).Is != watch.Goes {
		if is := p.Session(t.Context(), gone.Session); is.Is == watch.Goes {
			t.Fatalf("%+v", is)
		}
		time.Sleep(time.Millisecond)
	}
	p.is(gone.Session, watch.Standing{Is: watch.Over})
}

func TestAStoreThatIsNoUse(t *testing.T) {
	t.Parallel()
	there := provider(t, oidctest.Switches{})
	store := &row{text: []byte(`{"format": 2}`)}
	p := started(t, there, store)
	p.log.waitFor(t, "what was kept about sessions is no use: this kit does not know format 2")
	p.signs()
	p.stop()

	// The same store for another program.
	p = begin(t, there, store, 0, func(s *watch.Settings) { s.ClientID = "other" })
	p.log.waitFor(t, `what was kept about sessions is no use: it is for "service" at "`+there.URL+`"`)
	p.log.waitFor(t, "no news about sessions: idp says 401, invalid_client")
}

// One of them does not reach idp itself, and hears of everything from the other.
func TestTwoProcesses(t *testing.T) {
	t.Parallel()
	there, store := provider(t, oidctest.Switches{}), &row{}
	one := started(t, there, store)
	deaf := begin(t, there, store, 0, func(s *watch.Settings) { s.Address = "http://127.0.0.1:1" })
	who := deaf.signs()
	one.is(who.Session, watch.Standing{Is: watch.Goes, Sensitive: true})
	who = one.signs()
	deaf.is(who.Session, watch.Standing{Is: watch.Goes, Sensitive: true})
	there.EndSession(who.Session)
	if is := deaf.SessionEnds(t.Context(), who.Session); is.Is != watch.Over {
		t.Errorf("%+v", is)
	}

	// Two that both ask: whatever one of them takes away, the other finds.
	two := started(t, there, store)
	var all sync.WaitGroup
	for i := range 40 {
		all.Go(func() {
			p := []*program{one, two}[i%2]
			trip, who, err := p.comes(t.Context())
			if err == nil {
				err = p.Confirm(t.Context(), trip, who)
			}
			if err != nil {
				t.Error(err)
			}
		})
	}
	all.Wait()
	for _, p := range []*program{one, two} {
		if lines := p.log.with("comparing"); len(lines) != 0 {
			t.Errorf("%q", lines)
		}
	}
}

// Whoever is signed out at any moment of the sign-in is out.
func TestAThousandAtTheSameTime(t *testing.T) {
	t.Parallel()
	there := provider(t, oidctest.Switches{})
	p := started(t, there, &row{})
	var all sync.WaitGroup
	var mu sync.Mutex
	var sids []string
	yes := 0
	for range 10 {
		all.Go(func() {
			for range 100 {
				trip, who, err := p.comes(t.Context())
				if err != nil {
					t.Error(err)
					return
				}
				var both sync.WaitGroup
				both.Go(func() {
					time.Sleep(rand.N(3 * time.Millisecond))
					there.EndSession(who.Session)
				})
				err = p.Confirm(t.Context(), trip, who)
				both.Wait()
				mu.Lock()
				sids = append(sids, who.Session)
				if err == nil {
					yes++
				} else {
					refused(t, err, "unconfirmed", "this session was over before it began")
				}
				mu.Unlock()
			}
		})
	}
	all.Wait()
	t.Logf("%d of %d began", yes, len(sids))
	for _, sid := range sids {
		p.becomes(sid, watch.Over)
	}
	if lines := p.log.with("comparing"); len(lines) != 0 {
		t.Errorf("%q", lines)
	}
}

func TestAccounts(t *testing.T) {
	t.Parallel()
	there := provider(t, oidctest.Switches{})
	p := started(t, there, &row{})
	account := func(sub string, want watch.Is) {
		t.Helper()
		until(t, func() string { return fmt.Sprintf("%s does not become %s: %q", sub, want, p.log.with("")) },
			func() bool { return p.Account(t.Context(), sub).Is == want })
	}
	who := p.signs()
	account(who.Subject, watch.Goes)
	if c := p.Claims(who.Subject); c == nil || *c != (watch.Claims{Name: "Ada", Email: "ada@example.org", EmailVerified: true}) {
		t.Errorf("%+v", c)
	}
	renamed := watch.Claims{Name: "Ada Lovelace", Username: "ada"}
	there.Rename(who.Subject, renamed)
	until(t, func() string { return fmt.Sprintf("%+v", p.Claims(who.Subject)) }, func() bool { return *p.Claims(who.Subject) == renamed })
	account(who.Subject, watch.Goes)
	there.CloseAccount(who.Subject)
	account(who.Subject, watch.Closed)
	p.is(who.Session, watch.Standing{Is: watch.Over})
	trip, again, err := p.comes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	refused(t, p.Confirm(t.Context(), trip, again), "unconfirmed", "the account is closed")
	there.OpenAccount(who.Subject)
	account(who.Subject, watch.Goes)
	p.signs()
	there.RemoveAccount(who.Subject)
	account(who.Subject, watch.Closed)
	if c := p.Claims(who.Subject); c != nil {
		t.Errorf("%+v", c)
	}
	// One that nobody has heard of here: idp is asked at once.
	if is := p.Account(t.Context(), "nobody"); is.Is != watch.Rests {
		t.Errorf("%+v", is)
	}
	account("nobody", watch.Closed)
}

// Typed in the program's own page, moved, and back again: each is a sign-in like
// any other.
func TestAccountsFromServices(t *testing.T) {
	t.Parallel()
	there := provider(t, oidctest.Switches{})
	p := started(t, there, &row{})
	types := func() idpkit.Typed {
		t.Helper()
		typed, err := p.signIn.SignInHere(t.Context(), idpkit.Typing{
			Address: "ada@example.org", Password: idpkit.NewPassword(oidctest.Password), From: netip.MustParseAddr("192.0.2.7"),
		})
		if err != nil || typed.Person == nil {
			t.Fatalf("%+v, %v", typed, err)
		}
		return typed
	}
	typed := types()
	refused(t, p.Confirm(t.Context(), typed.Trip, *typed.Person), "ok", "")
	p.is(typed.Person.Session, watch.Standing{Is: watch.Goes, Sensitive: true})
	for _, wish := range []idpkit.Wish{idpkit.ToMove(idpkit.Moving{Name: "Ada"}), idpkit.ToSeparate("sub-1")} {
		address, trip, err := p.signIn.Begin(t.Context(), wish)
		if err != nil {
			t.Fatal(err)
		}
		who, err := p.signIn.Finish(t.Context(), trip, there.Visit(address))
		if err != nil || who.Purpose != trip.Purpose {
			t.Fatalf("%+v, %v", who, err)
		}
		refused(t, p.Confirm(t.Context(), trip, who), "ok", "")
	}
	there.Set(oidctest.Switches{Events: oidctest.Events{Announce: map[string]string{"sub": "sub-2"}}})
	typed = types()
	refused(t, p.Confirm(t.Context(), typed.Trip, *typed.Person), "unconfirmed", "idp has announced somebody else for this sign-in")
}

func TestWhatTheProgramSays(t *testing.T) {
	t.Parallel()
	there := provider(t, oidctest.Switches{})
	type list struct {
		accounts, administrators []string
		err                      error
	}
	var now atomic.Pointer[list]
	now.Store(&list{err: errors.New("no database")})
	three := 3
	p := beginWith(t, there, watch.Program{
		Accounts:       func(context.Context) ([]string, error) { return now.Load().accounts, now.Load().err },
		Administrators: func(context.Context) ([]string, error) { return now.Load().administrators, nil },
		KeptHere:       func(context.Context) (int, error) { return three, nil },
	}, &row{}, 0, nil)
	p.log.waitFor(t, "no news about sessions: the program cannot say its accounts: no database")
	now.Store(&list{})
	p.log.waitFor(t, "sessions are compared with idp")
	said := func(want oidctest.Compared) {
		t.Helper()
		want.AllAccounts, want.KeptHere = true, &three
		until(t, func() string { return fmt.Sprintf("the program said %+v, want %+v", there.Compared(), want) },
			func() bool { return reflect.DeepEqual(there.Compared(), want) })
	}
	said(oidctest.Compared{Sessions: []string{}, Accounts: []string{}, Administrators: []string{}})

	who := p.signs()
	before := there.Asked("/events/compare")
	now.Store(&list{accounts: []string{"sub-2"}, administrators: []string{who.Subject}})
	for range 100 {
		p.Changed()
	}
	said(oidctest.Compared{Sessions: []string{who.Session}, Accounts: []string{who.Subject, "sub-2"}, Administrators: []string{who.Subject}})
	time.Sleep(1500 * time.Millisecond)
	if again := there.Asked("/events/compare") - before; again != 1 {
		t.Errorf("compared %d times for one change", again)
	}

	// Separated: idp and the watch forget it.
	there.EndSession(who.Session)
	p.becomes(who.Session, watch.Over)
	if p.Claims(who.Subject) == nil {
		t.Error("nothing is known about them")
	}
	now.Store(&list{accounts: []string{"sub-2"}})
	p.Changed()
	said(oidctest.Compared{Sessions: []string{}, Accounts: []string{"sub-2"}, Administrators: []string{}})
	until(t, func() string { return "the watch still knows them" }, func() bool { return p.Claims(who.Subject) == nil })
}

// Whoever is gone for good is told to the program until it has cleared up, and not
// once more, also if it starts again in between.
func TestGoneForGood(t *testing.T) {
	t.Parallel()
	there, store := provider(t, oidctest.Switches{}), &row{}
	var mu sync.Mutex
	var linked, told []string
	broken := errors.New("no\ndatabase")
	says := watch.Program{
		Accounts: func(context.Context) ([]string, error) {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(linked), nil
		},
		Gone: func(_ context.Context, sub string) error {
			mu.Lock()
			defer mu.Unlock()
			told = append(told, sub)
			if broken == nil {
				linked = slices.DeleteFunc(linked, func(one string) bool { return one == sub })
			}
			return broken
		},
	}
	p := beginWith(t, there, says, store, 0, nil)
	p.log.waitFor(t, "sessions are compared with idp")
	who := p.signs()
	mu.Lock()
	linked = []string{who.Subject, "sub-2"}
	mu.Unlock()
	p.Changed()

	there.CloseAccount(who.Subject)
	p.becomes(who.Session, watch.Over)
	there.RemoveAccount(who.Subject)
	p.log.waitFor(t, fmt.Sprintf("the program has not cleared up after %q, who is gone: nodatabase", who.Subject))
	mu.Lock()
	if slices.Contains(told, "sub-2") || told[0] != who.Subject {
		t.Errorf("told: %q", told)
	}
	mu.Unlock()
	p.stop()

	// Another start: it is told again, and then it works.
	mu.Lock()
	broken, told = nil, nil
	mu.Unlock()
	p = beginWith(t, there, says, store, 0, nil)
	until(t, func() string { return fmt.Sprintf("idp hears of %+v", there.Compared()) },
		func() bool { return slices.Equal(there.Compared().Accounts, []string{"sub-2"}) })
	p.stop()
	beginWith(t, there, says, store, 0, nil).log.waitFor(t, "sessions are compared with idp")
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(told, []string{who.Subject}) {
		t.Errorf("told: %q", told)
	}
}

func TestConnected(t *testing.T) {
	t.Parallel()
	there := provider(t, oidctest.Switches{})
	keys := &row{}
	idp, err := idpkit.Open(t.Context(), "", idpkit.About{Redirect: back, Software: "tests", Version: "1"}, keys, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	p := &program{t: t, there: there, log: &lines{}}
	if p.Watch, err = watch.With(t.Context(), idp, watch.Program{}, &row{}, slog.New(p.log)); err != nil {
		t.Fatal(err)
	}
	if s := p.State(); s != (watch.State{}) {
		t.Errorf("%+v", s)
	}
	// Whoever signs with a key trusts no address but idp's own.
	there.Set(oidctest.Switches{Events: oidctest.Events{About: map[string]any{"poll_endpoint": "https://evil.example/events/poll"}}})
	if _, err := idp.Connect(t.Context(), there.Line()); err != nil {
		t.Fatal(err)
	}
	p.log.waitFor(t, "no news about sessions: "+there.URL+"/.well-known/ssf-configuration does not name its own addresses for programs")
	there.Set(oidctest.Switches{})
	p.log.waitFor(t, "sessions are compared with idp")
	p.signIn = idp.Provider()
	p.signs()
	if s := p.State(); !s.Connected || s.Number != 1 || s.FreshAt == 0 {
		t.Errorf("%+v", s)
	}
}

func TestSettings(t *testing.T) {
	good := watch.Settings{Issuer: "https://id.example.org", Address: "https://idp.internal", ClientID: "a", ClientSecret: "hidden"}
	if text := fmt.Sprintf("%v %+v %#v", good, good, good); strings.Contains(text, "hidden") {
		t.Error(text)
	}
	for says, change := range map[string]func(*watch.Settings){
		"issuer":                    func(s *watch.Settings) { s.Issuer = "id.example.org" },
		"address":                   func(s *watch.Settings) { s.Address = "http://idp.internal" },
		"client id":                 func(s *watch.Settings) { s.ClientID = "" },
		"ca: no certificate in PEM": func(s *watch.Settings) { s.CA = []byte("words") },
	} {
		s := good
		change(&s)
		if _, err := watch.Start(t.Context(), s, watch.Program{}, &row{}); err == nil || !strings.HasPrefix(err.Error(), says) {
			t.Errorf("%s: %v", says, err)
		}
	}
}

// How a program tests hours without idp, and what the idp for tests shows in
// order.
func TestHoursPassForAProgram(t *testing.T) {
	t.Parallel()
	there := provider(t, oidctest.Switches{})
	signIn, err := idpkit.New(there.Settings(back))
	if err != nil {
		t.Fatal(err)
	}
	log := &lines{}
	w, err := watch.Start(t.Context(), there.Watch(slog.New(log)), watch.Program{}, &row{})
	if err != nil {
		t.Fatal(err)
	}
	log.waitFor(t, "sessions are compared with idp")
	var sids []string
	for range 5 {
		address, trip, err := signIn.Begin(t.Context(), idpkit.SignIn)
		if err != nil {
			t.Fatal(err)
		}
		who, err := signIn.Finish(t.Context(), trip, there.Visit(address))
		if err == nil {
			err = w.Confirm(t.Context(), trip, who)
		}
		if err != nil {
			t.Fatal(err)
		}
		sids = append(sids, who.Session)
	}
	if got := there.Sessions("sub-1"); !slices.Equal(got, sids) {
		t.Errorf("%q, want %q", got, sids)
	}

	there.Set(oidctest.Switches{Silent: true})
	for _, c := range []struct {
		later time.Duration
		want  watch.Standing
	}{
		{20 * time.Minute, watch.Standing{Is: watch.Goes}}, {25 * time.Hour, watch.Standing{Is: watch.Rests}},
	} {
		there.Later(c.later)
		if got := w.Session(t.Context(), sids[0]); got != c.want {
			t.Errorf("after %s: %+v, want %+v", c.later, got, c.want)
		}
	}
}

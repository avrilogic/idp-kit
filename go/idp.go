package idpkit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

const (
	// maxSaid: bytes of an answer.
	maxSaid = 64 << 10
	// between two tries: 1 s, 2 s, 4 s … 1 min.
	apart       = time.Second
	apartAtMost = time.Minute
	// looksApart: idp is not asked more often whether it still knows the program.
	looksApart = 10 * time.Second
	// eager: so long a program that waits for an administrator asks as often as
	// idp wants, and later once a minute.
	eager = 10 * time.Minute
	// format is how what is kept is written.
	format = 1
)

// KeyStore is one text in the program's own store. It holds the program's
// private key: a program that can seal what it stores does so.
type KeyStore interface {
	// Load is the text that stands there; nil: there is none yet.
	Load(ctx context.Context) ([]byte, error)
	// Swap puts after in place of before. False, and nothing is changed: another
	// text stands there by now. Two copies of a program that start at the same
	// moment get one key because of it, so look and write in one transaction.
	Swap(ctx context.Context, before, after []byte) (bool, error)
}

// About is what the program says about itself.
type About struct {
	// Redirect is the program's own address for the way back from signing in. It
	// is also how a copy of the program notices that it is one.
	Redirect string
	// AfterLogout is where people may go after signing out. Empty: nowhere.
	AfterLogout string
	// BackchannelLogout is where it hears that somebody is signed out.
	BackchannelLogout string
	// Name is what this installation is called. Empty: as the software.
	Name string
	// Software is the one of the manifest, and Version is its.
	Software string
	Version  string
	// Accounts says what it can do with idp's accounts.
	Accounts []Accounts
}

// Accounts is what a program can do with idp's accounts. Whether it may is
// decided at idp.
type Accounts string

const (
	// Link: accounts that are there already can be connected.
	Link Accounts = "link"
	// Keep: idp can keep name and password.
	Keep Accounts = "keep"
	// ChangeHere: they can be changed in the program.
	ChangeHere Accounts = "change_here"
)

// Status is where the connection stands.
type Status string

const (
	// Off: there is no line. The program is on its own.
	Off Status = "off"
	// Connecting: it tries, and goes on trying. Reason says what hinders it.
	Connecting Status = "connecting"
	// Asking: it has no pairing key and waits for an administrator of idp, who
	// needs Code. Show it to administrators of the program only, with Link.
	Asking Status = "asking"
	// Connected, as ClientID at idp.
	Connected Status = "connected"
	// Trouble: it does not work, and somebody has to do something: Why.
	Trouble Status = "trouble"
)

// State is a Status with what belongs to it.
type State struct {
	Status Status
	// ClientID is what the program is called at idp.
	ClientID string
	// Code is what an administrator of idp has to type to connect this program,
	// and Link is where.
	Code, Link string
	// Why is what a page can say about trouble.
	Why Why
	// Reason is for the log and for administrators: parts of it come from
	// outside.
	Reason string
}

// Why there is no connection.
type Why string

const (
	// Refused: the pairing key was used, is too old, was withdrawn, or there is
	// none and programs may not ask.
	Refused Why = "refused"
	// Declined: the program asked, and an administrator of idp said no. It asks
	// again only if somebody pastes the line.
	Declined Why = "declined"
	// OtherHost: the pairing key was made for another address.
	OtherHost Why = "other_host"
	// NotIdp: somebody else answers in place of idp. Nothing was said to them.
	NotIdp Why = "not_idp"
	// NotTaken: idp cannot take what the program says about itself.
	NotTaken Why = "settings"
	// Elsewhere: idp knows the program at another address. This one is a copy, or
	// it has moved.
	Elsewhere Why = "elsewhere"
	// Unknown: idp does not know the program any more.
	Unknown Why = "unknown"
)

// Idp is the connection of this program with idp. The program makes a key of its
// own; the pairing key in the line is needed once, and nobody ever carries a
// secret that lasts.
//
//	// The line from the environment, if there is one.
//	idp, err := idpkit.Open(ctx, os.Getenv("IDP"), idpkit.About{
//		Redirect: "https://notes.example.org/auth/idp/callback",
//		Software: "field_notes",
//		Version:  "1.4.0",
//	}, store, nil)
//
//	// On a page, for each request: nil while it is not connected.
//	if provider := idp.Provider(); provider != nil {
//		address, trip, err := provider.Begin(ctx, idpkit.SignIn)
//	}
//
//	// An administrator pasted a line.
//	state, err := idp.Connect(ctx, pasted)
//
// Without idp the program runs all the same.
type Idp struct {
	ended  <-chan struct{}
	ways   *web.Ways
	orders chan order

	mu         sync.RWMutex
	state      State
	provider   *Provider
	connection *Connection
}

type order struct {
	line   line
	answer chan<- done
}

type done struct {
	state State
	err   error
}

// Format prints where it stands.
func (i *Idp) Format(f fmt.State, _ rune) { _, _ = fmt.Fprintf(f, "Idp(%s)", i.State().Status) }

// Open takes what was kept, or begins with the line; an empty one is none. It
// does not wait for idp, and goes on until ctx ends.
//
// What was kept counts, and the line does not matter any more, unless it brings
// a pairing key that this program has not used yet.
//
// A line without a pairing key asks: the program waits, with a code, until an
// administrator of idp says yes.
//
// The error: a line or an address that cannot be used, or a store that cannot.
func Open(ctx context.Context, text string, about About, store KeyStore, log *slog.Logger) (*Idp, error) {
	if err := Usable(about.Redirect); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	i := &Idp{ended: ctx.Done(), ways: web.NewWays(nil), orders: make(chan order), state: State{Status: Off}}
	w := &worker{Idp: i, about: about, store: store, log: log, lost: make(chan struct{}, 1)}
	var l *line
	if text != "" {
		read, err := readLine(text)
		if err != nil {
			return nil, err
		}
		l = &read
	}
	declined, err := w.begin(ctx, l)
	if err != nil {
		return nil, err
	}
	if err := w.show(declined); err != nil {
		return nil, err
	}
	go w.run(ctx)
	return i, nil
}

// Connection is one that stands: where idp is, and who the program is there.
type Connection struct {
	// Issuer is idp's name, as it stands in all tokens.
	Issuer string
	// Address is where programs ask.
	Address string
	// ClientID is what the program is called at idp.
	ClientID string
	// Key is the private one that idp knows the program by: P-256 as PKCS #8, in
	// base64url without padding.
	Key Secret
	// CA is the certificate of idp's own CA, as PEM: one, or two while it is
	// changed. Empty only with http, on this machine.
	CA string
}

// Known is [Open] for a program that came to its connection in another way than
// by a line. Nothing is kept: the program does that itself.
//
// The error: a part of it that cannot be used.
func Known(ctx context.Context, c Connection, about About, log *slog.Logger) (*Idp, error) {
	kept, err := c.kept(about.Redirect)
	if err != nil {
		return nil, err
	}
	return Open(ctx, "", about, &inMemory{text: kept}, log)
}

// Connection is the one of this moment, for a program that has to show it to a
// part of its own. Nil: it is not connected.
func (i *Idp) Connection() *Connection {
	i.mu.RLock()
	defer i.mu.RUnlock()
	if i.connection == nil {
		return nil
	}
	c := *i.connection
	return &c
}

func (c Connection) kept(redirect string) ([]byte, error) {
	for _, wrong := range []error{web.Fits("issuer", c.Issuer), web.Fits("address", c.Address)} {
		if wrong != nil {
			return nil, wrong
		}
	}
	if c.ClientID == "" {
		return nil, errors.New("client id: missing")
	}
	if _, err := web.ReadKey(string(c.Key)); err != nil {
		return nil, err
	}
	l := line{Issuer: host(c.Issuer), At: host(c.Address)}
	for block, rest := pem.Decode([]byte(c.CA)); block != nil; block, rest = pem.Decode(rest) {
		if block.Type == "CERTIFICATE" {
			l.CA = append(l.CA, sha256.Sum256(block.Bytes))
		}
	}
	// What cannot be a line is none.
	if again, err := readLine(l.write(false)); err != nil || !again.sameWay(l) || again.At != l.At {
		return nil, errors.New("connection: with https it needs idp's internal address and one or two certificates of its CA, with http neither")
	}
	return json.Marshal(stored{Format: format, Now: &connected{
		Line: l.write(false), Key: string(c.Key), ClientID: c.ClientID, CA: c.CA, Redirect: redirect,
	}})
}

// inMemory is the store of a program that keeps its connection itself.
type inMemory struct {
	mu   sync.Mutex
	text []byte
}

func (m *inMemory) Load(context.Context) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.text, nil
}

func (m *inMemory) Swap(_ context.Context, before, after []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !bytes.Equal(m.text, before) {
		return false, nil
	}
	m.text = after
	return true, nil
}

// Usable says whether idp can send people back to this address: with https, or
// on this machine. [Open] refuses all others.
func Usable(redirect string) error { return web.Fits("redirect", redirect) }

// State is where the connection stands.
func (i *Idp) State() State {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.state
}

// Provider is what people sign in with. Nil while the program is not connected:
// ask again for each request.
func (i *Idp) Provider() *Provider {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.provider
}

// ProofFor proves to another program at the same idp who this one is, for the
// header Authorization:
//
//	proof, err := idp.ProofFor("field-notes")
//	if err != nil {
//		return err
//	}
//	request.Header.Set("Authorization", string(proof))
//
// Ask for a new one for each call, also for one that is sent a second time: it is
// good for a minute, for that program, once. Send it over https only. What this
// program may do there is given at idp; idp is not asked now and may be away.
//
// The program is what the other one is called at idp. It belongs into the
// settings, never take it from an answer: whoever may say it gets a proof that is
// good elsewhere.
//
// The error: there is nothing to prove with, because the program is not connected
// or has found out that it is a copy. Or that cannot be the name of a program.
func (i *Idp) ProofFor(program string) (Secret, error) {
	strange := func(r rune) bool {
		return !strings.ContainsRune("-._~", r) && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	}
	if program == "" || strings.ContainsFunc(program, strange) {
		return "", fmt.Errorf("program %q: this is no id", web.Clean(program))
	}
	way := i.ways.Now()
	if way == nil || !way.Signs() {
		why := "there is no key that idp knows"
		if s := i.State(); s.Status == Trouble {
			why = s.Reason
		}
		return "", fmt.Errorf("not connected with idp: %s", why)
	}
	signed, err := way.Key.ForProgram(way.ID, way.Issuer+"/programs/"+program)
	if err != nil {
		return "", fmt.Errorf("the program's own key does not sign: %w", err)
	}
	return Secret("Bearer " + signed), nil
}

// Connect connects by a line that an administrator pasted, also anew, with a new
// key. An older connection goes on until the new one stands. It returns how the
// first try ended.
//
// Let only an administrator do this, who has just typed the password again:
// whoever names the idp decides who people are.
//
// The error: a line that cannot be read, or a store that cannot be used.
func (i *Idp) Connect(ctx context.Context, text string) (State, error) {
	l, err := readLine(text)
	if err != nil {
		return State{}, err
	}
	answer := make(chan done, 1)
	select {
	case i.orders <- order{l, answer}:
	case <-i.ended:
		return State{}, errors.New("the connection with idp has ended")
	case <-ctx.Done():
		return State{}, ctx.Err()
	}
	select {
	case d := <-answer:
		return d.state, d.err
	case <-i.ended:
		return State{}, errors.New("the connection with idp has ended")
	case <-ctx.Done():
		return State{}, ctx.Err()
	}
}

// Ways is for the packages guard and watch.
func (i *Idp) Ways() *web.Ways { return i.ways }

func (i *Idp) set(state State, provider *Provider) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.state, i.provider, i.connection = state, provider, nil
}

// stored is what stands in the store.
type stored struct {
	Format int        `json:"format"`
	Now    *connected `json:"now,omitempty"`
	// Next is a line that is being tried, with the key for it. Kept before
	// anything is sent: an answer may get lost, and the pairing key works once.
	Next *begun `json:"next,omitempty"`
	// Declined is the idp at which an administrator said no.
	Declined string `json:"declined,omitempty"`
}

type begun struct {
	Line string `json:"line"`
	Key  string `json:"key"`
}

type connected struct {
	// Line is without the pairing key, and Used says which one it was.
	Line     string `json:"line"`
	Used     string `json:"used,omitempty"`
	Key      string `json:"key"`
	ClientID string `json:"client_id"`
	// CA holds the certificates of idp's own CA that were recognised.
	CA string `json:"ca"`
	// Redirect is the program's own address that idp knows.
	Redirect string `json:"redirect"`
}

func newBegun(l line) (begun, error) {
	key, err := web.NewKey()
	if err != nil {
		return begun{}, err
	}
	return begun{l.write(true), key.Text()}, nil
}

// bringsNewKey: somebody made a new pairing key for this program, and it did not
// use it yet.
func (c *connected) bringsNewKey(l line) bool { return l.Key != "" && l.mark() != c.Used }

// moved: the same idp at another internal address or with another CA.
func (c *connected) moved(l line) error {
	known, err := keptLine(c.Line)
	if err == nil && !known.sameWay(l) {
		c.Line, c.CA = l.write(false), ""
	}
	return err
}

func (c *connected) caIsMissing() (bool, error) {
	l, err := keptLine(c.Line)
	return c.CA == "" && len(l.CA) > 0, err
}

// said is how idp answered.
type said struct {
	clientID  string
	redirects []string
	ca        string
	// no is final. Later: it may work the next time.
	no    *State
	later string
	// waits for an administrator, and is asked again after every.
	waits *State
	every time.Duration
}

func no(why Why, reason string, args ...any) said {
	return said{no: &State{Status: Trouble, Why: why, Reason: fmt.Sprintf(reason, args...)}}
}

func later(err error) said { return said{later: err.Error()} }

type worker struct {
	*Idp
	about About
	store KeyStore
	log   *slog.Logger
	// lost gets something when idp did not know the program.
	lost chan struct{}
	// text is the store, as it was read or written last.
	text []byte
	kept stored
	// look: idp has to say what it knows about this program.
	look   bool
	looked time.Time
	failed int
	// every: how often idp wants to be asked by a program that waits, with this
	// code since then.
	every time.Duration
	code  string
	since time.Time
	// last is what was logged last.
	last string
}

func (w *worker) say(level slog.Level, text string) {
	if w.last != text {
		w.last = text
		w.log.Log(context.Background(), level, text)
	}
}

func storeError(err error) error { return fmt.Errorf("the store: %s", web.Clean(err.Error())) }

func (w *worker) load(ctx context.Context) error {
	text, err := w.store.Load(ctx)
	if err != nil {
		return storeError(err)
	}
	w.text, w.kept = text, stored{}
	if text == nil {
		return nil
	}
	if err := json.Unmarshal(text, &w.kept); err != nil {
		return storeError(err)
	}
	if w.kept.Format > format {
		return storeError(errors.New("what stands there was written by a newer kit"))
	}
	return nil
}

// save: false, somebody else was faster, and nothing is saved.
func (w *worker) save(ctx context.Context) (bool, error) {
	w.kept.Format = format
	after, err := json.Marshal(w.kept)
	if err != nil {
		return false, err
	}
	if w.text != nil && bytes.Equal(w.text, after) {
		return true, nil
	}
	swapped, err := w.store.Swap(ctx, w.text, after)
	if err != nil {
		return false, storeError(err)
	}
	if swapped {
		w.text = after
	}
	return swapped, nil
}

// change changes what is kept, also if others do so at the same moment.
func (w *worker) change(ctx context.Context, change func(*stored) error) error {
	for range 5 {
		if err := change(&w.kept); err != nil {
			return err
		}
		if saved, err := w.save(ctx); saved || err != nil {
			return err
		}
		if err := w.load(ctx); err != nil {
			return err
		}
	}
	return errors.New("the store: it is changed again and again")
}

// declined: whoever got a no does not ask again by itself.
func declined() *State {
	return &State{Status: Trouble, Why: Declined, Reason: "an administrator of idp said no"}
}

// begin returns what hinders the line, if it is not even tried.
func (w *worker) begin(ctx context.Context, l *line) (*State, error) {
	if err := w.load(ctx); err != nil || l == nil {
		return nil, err
	}
	if now := w.kept.Now; now != nil && !now.bringsNewKey(*l) {
		known, err := keptLine(now.Line)
		if err != nil {
			return nil, err
		}
		if known.Issuer != l.Issuer {
			w.say(slog.LevelWarn, "the line names another idp, without a new pairing key; the one that is connected goes on")
			return nil, nil
		}
	}
	if w.kept.Now == nil && l.Key == "" && w.kept.Declined == l.Issuer {
		return declined(), nil
	}
	return nil, w.change(ctx, func(k *stored) error {
		switch {
		case k.Now != nil && !k.Now.bringsNewKey(*l):
			return k.Now.moved(*l)
		case k.Next != nil && k.Next.Line == l.write(true):
			// The same key pair: maybe idp knows it already, and only the answer
			// got lost.
			return nil
		}
		next, err := newBegun(*l)
		k.Next, k.Declined = &next, ""
		return err
	})
}

// show shows what is kept, as far as that can be said without idp.
func (w *worker) show(trouble *State) error {
	now := w.kept.Now
	if now != nil && trouble == nil && now.Redirect == w.about.Redirect {
		missing, err := now.caIsMissing()
		if err != nil {
			return err
		}
		if !missing {
			return w.goBy(now)
		}
	}
	state := State{Status: Off}
	switch {
	case trouble != nil:
		state = *trouble
	case now != nil:
		w.look = true
		state = State{Status: Connecting}
	case w.kept.Next != nil:
		state = State{Status: Connecting}
	}
	w.ways.Set(nil)
	w.set(state, nil)
	return nil
}

// goBy goes the way that is kept. Another one only if it is: a provider remembers
// things.
func (w *worker) goBy(now *connected) error {
	before := w.ways.Now()
	l, err := keptLine(now.Line)
	if err != nil {
		return err
	}
	if before != nil && before.ID == now.ClientID && before.Key.Text() == now.Key && before.At == l.At {
		return nil
	}
	key, err := web.ReadKey(now.Key)
	if err != nil {
		return err
	}
	client, err := trusting(now.CA)
	if err != nil {
		return err
	}
	way := &web.Way{HTTP: client, At: l.At, ID: now.ClientID, Key: key, Issuer: l.Issuer, Lost: w.lost}
	w.set(State{Status: Connected, ClientID: now.ClientID}, over(way, l.Issuer, w.about.Redirect))
	w.mu.Lock()
	w.connection = &Connection{Issuer: l.Issuer, Address: l.At, ClientID: now.ClientID, Key: Secret(now.Key), CA: now.CA}
	w.mu.Unlock()
	w.ways.Set(way)
	return nil
}

// hindered says what hinders it, while it goes on trying.
func (w *worker) hindered(why string) State {
	w.failed++
	w.say(slog.LevelWarn, "not connected with idp yet: "+why)
	state := State{Status: Connecting, Reason: why}
	if w.ways.Now() == nil { // an older connection goes on
		w.set(state, nil)
	}
	return state
}

func (w *worker) run(ctx context.Context) {
	for {
		var due <-chan time.Time
		var timer *time.Timer
		if w.look || w.kept.Next != nil {
			timer = time.NewTimer(w.pause())
			due = timer.C
		}
		lost := w.lost
		if w.look {
			lost = nil
		}
		select {
		case <-ctx.Done():
			return
		case o := <-w.orders:
			state, err := w.paste(ctx, o.line)
			o.answer <- done{state, err}
		case <-lost:
			w.look = true
		case <-due:
			if _, err := w.step(ctx); err != nil && ctx.Err() == nil {
				w.hindered(err.Error())
			}
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// pause is only half of it by chance: many programs would come back at the same
// moment.
func (w *worker) pause() time.Duration {
	var pause time.Duration
	switch {
	case w.failed > 0:
		most := min(apart<<(min(w.failed, 7)-1), apartAtMost)
		pause = time.Duration(float64(most) * (0.5 + rand.Float64()/2))
	case w.kept.Next != nil:
		pause = pace(w.every, time.Since(w.since))
	}
	if w.kept.Next == nil && !w.looked.IsZero() {
		pause = max(pause, looksApart-time.Since(w.looked))
	}
	return pause
}

// pace is how long a program that waits for an administrator waits until it asks
// again.
func pace(every, waited time.Duration) time.Duration {
	if every > 0 && waited > eager {
		return max(every, apartAtMost)
	}
	return every
}

func (w *worker) step(ctx context.Context) (State, error) {
	if w.kept.Next != nil {
		return w.pair(ctx, *w.kept.Next)
	}
	return w.ask(ctx)
}

func (w *worker) paste(ctx context.Context, l line) (State, error) {
	if err := w.load(ctx); err != nil {
		return State{}, err
	}
	if now := w.kept.Now; now != nil && !now.bringsNewKey(l) {
		known, err := keptLine(now.Line)
		if err != nil {
			return State{}, err
		}
		if known.Issuer == l.Issuer && (w.ways.Now() != nil || !known.sameWay(l)) {
			err := w.change(ctx, func(k *stored) error {
				if k.Now == nil {
					return nil
				}
				return k.Now.moved(l)
			})
			if err == nil {
				err = w.show(nil)
			}
			if err == nil && w.look {
				return w.ask(ctx)
			}
			return w.State(), err
		}
	}
	next, err := newBegun(l)
	if err != nil {
		return State{}, err
	}
	if there := w.kept.Next; there != nil && there.Line == next.Line {
		// The same line once more: the key, and with it the code, stay.
		next = *there
	}
	if err := w.change(ctx, func(k *stored) error {
		k.Next, k.Declined = &begun{next.Line, next.Key}, ""
		return nil
	}); err != nil {
		return State{}, err
	}
	w.failed, w.last = 0, ""
	return w.pair(ctx, next)
}

// pair tries a line.
func (w *worker) pair(ctx context.Context, next begun) (State, error) {
	l, err := keptLine(next.Line)
	if err != nil {
		return State{}, err
	}
	key, err := web.ReadKey(next.Key)
	if err != nil {
		return State{}, err
	}
	drop := func(k *stored) {
		if k.Next != nil && *k.Next == next {
			k.Next = nil
		}
	}
	s := w.knock(ctx, l, key, "")
	w.every = s.every
	if s.later != "" {
		return w.hindered(s.later), nil
	}
	if s.waits != nil {
		if w.code != s.waits.Code {
			w.code, w.since = s.waits.Code, time.Now()
		}
		w.failed = 0
		w.say(slog.LevelInfo, fmt.Sprintf("asks %s to be connected; an administrator there needs the code %s: %s", l.Issuer, s.waits.Code, s.waits.Link))
		if w.ways.Now() == nil { // an older connection goes on
			w.set(*s.waits, nil)
		}
		return *s.waits, nil
	}
	if s.no != nil {
		if err := w.change(ctx, func(k *stored) error {
			drop(k)
			if s.no.Why == Declined {
				k.Declined = l.Issuer
			}
			return nil
		}); err != nil {
			return State{}, err
		}
		w.say(slog.LevelWarn, "not connected with idp: "+s.no.Reason)
		w.failed = 0
		trouble := s.no
		if w.kept.Now != nil { // an older connection goes on
			trouble = nil
		}
		return *s.no, w.show(trouble)
	}
	now := connected{l.write(false), l.mark(), next.Key, s.clientID, s.ca, w.about.Redirect}
	if err := w.change(ctx, func(k *stored) error {
		drop(k)
		one := now
		k.Now = &one
		return nil
	}); err != nil {
		return State{}, err
	}
	w.failed, w.look = 0, false
	if err := w.show(nil); err != nil {
		return State{}, err
	}
	w.say(slog.LevelInfo, "connected with "+l.Issuer+" as "+s.clientID)
	return w.State(), nil
}

// ask asks idp what it knows about this program.
func (w *worker) ask(ctx context.Context) (State, error) {
	w.looked = time.Now()
	before := w.text
	if err := w.load(ctx); err != nil {
		return State{}, err
	}
	if w.kept.Now == nil || !bytes.Equal(before, w.text) {
		// Another copy of the program has connected anew.
		w.look = false
		err := w.show(nil)
		return w.State(), err
	}
	now := *w.kept.Now
	l, err := keptLine(now.Line)
	if err != nil {
		return State{}, err
	}
	key, err := web.ReadKey(now.Key)
	if err != nil {
		return State{}, err
	}
	l.Key = ""
	s := w.knock(ctx, l, key, now.ClientID)
	switch {
	case s.later != "":
		return w.hindered(s.later), nil
	case s.no != nil && s.no.Why == NotTaken:
		// That says nothing about whether idp knows the program.
		return w.hindered(s.no.Reason), nil
	case s.no != nil && s.no.Why == Refused:
		err = w.trouble(Unknown, "idp does not know this program any more; it has to be connected anew")
	case s.no != nil:
		err = w.trouble(s.no.Why, s.no.Reason)
	case slices.Contains(s.redirects, w.about.Redirect):
		if err := w.change(ctx, func(k *stored) error {
			if k.Now != nil && k.Now.Key == now.Key {
				k.Now.Redirect, k.Now.CA = w.about.Redirect, s.ca
			}
			return nil
		}); err != nil {
			return State{}, err
		}
		err = w.show(nil)
		w.last = ""
	default:
		known := ""
		if len(s.redirects) > 0 {
			known = s.redirects[0]
		}
		err = w.trouble(Elsewhere, fmt.Sprintf("idp knows this program at %s, not at %s: this one is a copy, or it has moved",
			host(known), host(w.about.Redirect)))
	}
	w.failed, w.look = 0, false
	return w.State(), err
}

func (w *worker) trouble(why Why, reason string) error {
	w.say(slog.LevelWarn, "not connected with idp: "+reason)
	return w.show(&State{Status: Trouble, Why: why, Reason: reason})
}

// knock registers the program, or asks what is registered. Whoever answers has
// to be recognised before anything is said.
func (w *worker) knock(ctx context.Context, l line, key *web.Key, known string) said {
	ctx, cancel := context.WithTimeout(ctx, 2*web.Patience)
	defer cancel()
	ca, not := recognised(ctx, l)
	if not != nil {
		return *not
	}
	client, err := trusting(ca)
	if err != nil {
		return later(err)
	}
	address := l.At + "/oauth/register"
	proof, err := key.Proof(address)
	if err != nil {
		return later(err)
	}
	body, err := json.Marshal(w.words(key, known))
	if err != nil {
		return later(err)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return later(err)
	}
	r.Header.Set("DPoP", proof)
	r.Header.Set("Content-Type", "application/json")
	if l.Key != "" {
		r.Header.Set("Authorization", "Bearer "+string(l.Key))
	}
	answer, err := web.Call(client, r, maxSaid)
	if err != nil {
		return later(err)
	}
	var there struct {
		Error     string   `json:"error"`
		ClientID  string   `json:"client_id"`
		Redirects []string `json:"redirect_uris"`
		Code      string   `json:"code"`
		Link      string   `json:"link"`
		Interval  int      `json:"interval"`
	}
	_ = json.Unmarshal(answer.Body, &there) // without words there is still the status
	switch status := answer.Status; {
	case status == http.StatusCreated && there.ClientID == "":
		return said{later: "idp does not say what this program is called"}
	case status == http.StatusCreated:
		return said{clientID: there.ClientID, redirects: there.Redirects, ca: ca}
	case status == http.StatusAccepted && known != "":
		return said{later: "idp takes it for a new one"}
	case status == http.StatusAccepted:
		return waits(l, there.Code, there.Link, there.Interval)
	case status == http.StatusBadRequest && there.Error == "invalid_dpop_proof":
		// The pairing key is still open: nothing is lost by trying again.
		return said{later: web.Refused(answer) + "; is the clock of this machine right?"}
	case status == http.StatusBadRequest:
		return no(NotTaken, "what this program says about itself: %s", web.Refused(answer))
	case status == http.StatusForbidden && there.Error == "other_host":
		return no(OtherHost, "the pairing key was made for another address than %s", host(w.about.Redirect))
	case status == http.StatusForbidden && there.Error == "access_denied" && l.Key == "":
		return said{no: declined()}
	case (status == http.StatusUnauthorized || status == http.StatusForbidden) && l.Key == "":
		return no(Refused, "idp takes no program without a pairing key")
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return no(Refused, "the pairing key was used before, is too old, or was withdrawn")
	}
	return said{later: web.Refused(answer)}
}

// waits reads for what an administrator has to be asked. The page of the program
// shows it, so nothing else than a code and an address at idp gets there.
func waits(l line, code, link string, interval int) said {
	letter := func(r rune) bool { return r == '-' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' }
	other := strings.ContainsFunc(code, func(r rune) bool { return !letter(r) })
	if code == "" || len(code) > 20 || other || !strings.HasPrefix(link, l.Issuer+"/") || web.Clean(link) != link {
		return said{later: "idp says that it waits, but not for what"}
	}
	every := time.Duration(min(max(interval, 1), 60)) * time.Second
	return said{waits: &State{Status: Asking, Code: code, Link: link}, every: every}
}

// words are what the program says about itself (RFC 7591).
func (w *worker) words(key *web.Key, known string) map[string]any {
	words := map[string]any{
		"redirect_uris":              []string{w.about.Redirect},
		"token_endpoint_auth_method": "private_key_jwt",
		"software_id":                w.about.Software,
		"software_version":           w.about.Version,
		"jwks":                       map[string]any{"keys": []any{key.Public()}},
		"idp_accounts":               append([]Accounts{}, w.about.Accounts...),
	}
	if w.about.AfterLogout != "" {
		words["post_logout_redirect_uris"] = []string{w.about.AfterLogout}
	}
	for name, value := range map[string]string{
		"client_name": w.about.Name, "backchannel_logout_uri": w.about.BackchannelLogout, "client_id": known,
	} {
		if value != "" {
			words[name] = value
		}
	}
	return words
}

// host is the part of an address that says whose it is.
func host(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return web.Clean(address)
	}
	return origin(u)
}

// trusting is a connection that believes this CA alone. Without one it is on
// this machine.
func trusting(ca string) (*http.Client, error) {
	if ca == "" {
		return web.Client(nil), nil
	}
	pool, err := web.Authority([]byte(ca))
	if err != nil {
		return nil, err
	}
	return web.Client(pool), nil
}

// recognised are the certificates of idp's own CA, if they are those of the
// line. This is the one request that does not check who answers; it says nothing
// about the program, and brings back nothing else.
func recognised(ctx context.Context, l line) (string, *said) {
	if len(l.CA) == 0 {
		return "", nil
	}
	hindered := func(err error) (string, *said) {
		s := later(err)
		return "", &s
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, l.At+"/ca", nil)
	if err != nil {
		return hindered(err)
	}
	answer, err := web.Call(web.Blind(), r, maxSaid)
	if err != nil {
		return hindered(err)
	}
	if answer.Status != http.StatusOK {
		return hindered(fmt.Errorf("%s/ca says %d", l.At, answer.Status))
	}
	var ours []byte
	for block, rest := pem.Decode(answer.Body); block != nil; block, rest = pem.Decode(rest) {
		if block.Type == "CERTIFICATE" && slices.Contains(l.CA, sha256.Sum256(block.Bytes)) {
			ours = append(ours, pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes})...)
		}
	}
	if len(ours) == 0 {
		s := no(NotIdp, "whoever answers at %s is not the idp of this line: its CA is another one", l.At)
		return "", &s
	}
	return string(ours), nil
}

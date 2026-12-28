// Package guard says whether somebody may do something: by the roles that idp
// gave them, by those of the program's own database, or by the one while it
// looks at the other.
//
//	g, err := guard.Start(ctx, manifest, guard.Settings{
//		Address:      "https://idp.internal:8861",
//		ClientID:     "field-notes",
//		ClientSecret: idpkit.Secret(fromAFile),
//		Mode:         guard.Compare,
//	}, store) // manifest is JSON, built into the program with go:embed
//
//	account := guard.Account{ID: "7", Sub: sub, Roles: []string{"editor"}}
//	answer := g.Check(account, "page.edit", nil, rights.Now{})
//	if refusal := answer.ForPerson(); refusal != nil {
//		slog.Warn("refused", "why", answer.ForLog()) // person, action, reason, version
//		http.Error(w, refusal.String(), http.StatusForbidden) // This needs “Write pages”. Ada can help.
//	}
//
// It never waits for idp when it is asked; only [Guard.Machine] and
// [Guard.Caller] do, for a key or a program that is not known here. Every error
// is a no.
package guard

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	idpkit "code.jeanavril.com/jean/idp-kit/go"
	"code.jeanavril.com/jean/idp-kit/go/internal/web"
	"code.jeanavril.com/jean/idp-kit/go/rights"
)

// Mode says who decides.
type Mode string

const (
	// Own: the roles of the program's own database. idp is neither told nor
	// asked.
	Own Mode = "own"
	// Compare: they too, and the log names every answer that idp would give
	// differently.
	Compare Mode = "compare"
	// Idp: idp's roles for accounts that are connected with it, the program's own
	// for the others.
	Idp Mode = "idp"
)

// ParseMode reads a setting.
func ParseMode(s string) (Mode, error) {
	if m := Mode(s); m == Own || m == Compare || m == Idp {
		return m, nil
	}
	return "", fmt.Errorf("rights %q: own, compare or idp", s)
}

// Settings say how the program reaches idp, and who decides.
type Settings struct {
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
	// Mode says who decides.
	Mode Mode
	// Log is where lines go; nil: slog.Default().
	Log *slog.Logger
}

// Account is who asks, as the program knows them.
type Account struct {
	// ID is the account in the program, for the log.
	ID string
	// Sub is the person at idp, if the account is connected with one.
	Sub string
	// Roles it has in the program's own database, by their names in the manifest.
	// Others give nothing.
	Roles []string
	// Also holds actions that it has there besides: from roles that people made
	// in the program itself.
	Also []string
	// Machine is who asks in their place by a key of idp: [Guard.Machine]. Then
	// Sub is whose key it is, whatever is said here, and Chosen counts for nothing.
	Machine *Machine
	// Key: it asks by a key of the program's own.
	Key *rights.Key
	// Chosen is the role that they chose to use alone, out of [Guard.Roles]. Keep
	// it with the session and leave it out for keys. It only takes away.
	Chosen string
}

// Standing is where the rights of idp stand.
type Standing struct {
	// Mode says who decides.
	Mode Mode
	// At is which rights of idp are here. Nil: none yet.
	At *rights.At
	// Heard: so many seconds ago idp said that they are still these.
	Heard int64
	// Trouble is why idp cannot be asked at the moment.
	Trouble string
}

// Guard knows what everybody may do.
type Guard struct {
	manifest *Manifest
	mode     Mode
	log      *slog.Logger
	// ways: nil without idp.
	ways *web.Ways

	mu     sync.RWMutex
	bundle *rights.Bundle
	// heard is when idp said that this still holds, by the clock on the wall: it
	// has to be right after a restart, too.
	heard   int64
	trouble string

	// What was logged today already.
	loggedMu sync.Mutex
	today    int64
	logged   map[[2]string]bool

	// look: somebody is not in the copy, maybe there is a newer one.
	look chan struct{}
	// knowsWhere: the program has said where somebody is. idp shows it to whoever
	// writes a rule about networks.
	knowsWhere atomic.Bool

	// next is the question for all who bring a key that is not known here.
	next atomic.Pointer[round]
	// used holds what idp has not been told about yet.
	usedMu sync.Mutex
	used   used

	// takesPrograms: others may come for themselves.
	takesPrograms atomic.Bool
	// seen is what they brought already.
	seen seen
}

// clocks: two looks at the same one. A little back is the clock being set right.
const clocks = 60

func (g *Guard) clock() int64 {
	if g.ways == nil {
		return time.Now().Unix()
	}
	return g.ways.Clock()
}

func age(heard, now int64) int64 {
	if age := now - heard; age < -clocks || age > 0 {
		return age
	}
	return 0
}

// WithoutIdp makes a guard that decides by the roles of the program's own
// database. The error: the manifest cannot be decided by.
func WithoutIdp(manifest []byte, log *slog.Logger) (*Guard, error) {
	m, err := ReadManifest(manifest)
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	return &Guard{manifest: m, mode: Own, log: log, look: make(chan struct{}, 1)}, nil
}

// Start takes what was kept, sends the manifest and goes on asking idp for what
// is new, until ctx ends. It does not wait for idp. With Own idp is left alone.
//
// The error: settings or a manifest that cannot work, or a store that cannot be
// read. Without it nobody knows which rights would be old ones.
func Start(ctx context.Context, manifest []byte, s Settings, store Store) (*Guard, error) {
	g, err := WithoutIdp(manifest, s.Log)
	if err != nil {
		return nil, err
	}
	if g.mode, err = ParseMode(string(s.Mode)); err != nil {
		return nil, err
	}
	ways, err := web.Fixed(s.Address, s.ClientID, string(s.ClientSecret), s.CA, "")
	if err != nil {
		return nil, err
	}
	return g.by(ctx, ways, store)
}

// With does the same for a program that is connected by [idpkit.Idp], or will
// be: until then everybody is an account of its own, and those of idp may
// nothing.
func With(ctx context.Context, idp *idpkit.Idp, manifest []byte, mode Mode, log *slog.Logger, store Store) (*Guard, error) {
	g, err := WithoutIdp(manifest, log)
	if err != nil {
		return nil, err
	}
	if g.mode, err = ParseMode(string(mode)); err != nil {
		return nil, err
	}
	return g.by(ctx, idp.Ways(), store)
}

func (g *Guard) by(ctx context.Context, ways *web.Ways, store Store) (*Guard, error) {
	if g.mode == Own {
		return g, nil
	}
	g.ways = ways
	g.next.Store(newRound())
	l := &link{Guard: g, store: store}
	// With what was kept, if there is a way already.
	if way := ways.Now(); way != nil {
		if err := l.goBy(ctx, way); err != nil {
			return nil, err
		}
	}
	go l.run(ctx)
	return g, nil
}

// Roles says of which roles this account can choose one to use alone, the widest
// first: its own, and those that lie in one of them. None: there is nothing to
// switch, because it has one role and no more.
//
// Roles that an administrator made at idp are not among them: idp does not tell
// their names. As long as nothing is chosen they count like all others. And a
// machine has nothing to choose.
func (g *Guard) Roles(who Account) []Role {
	if who.Machine != nil {
		return []Role{}
	}
	var names []string
	besides := false
	if g.mode != Idp || who.Sub == "" {
		all := &g.manifest.rights
		names = all.ChoicesOf(who.Roles...)
		besides = slices.ContainsFunc(who.Also, func(action string) bool {
			_, known := all.Actions[action]
			return known && !slices.ContainsFunc(who.Roles, func(role string) bool { return all.Roles[role][action] })
		})
	} else if bundle := g.Bundle(); bundle != nil {
		names = bundle.Choices(who.Sub, g.clock())
	}
	known := []Role{}
	if len(names) < 2 && !besides {
		return known
	}
	for _, name := range names {
		if role, ok := g.manifest.Role(name); ok {
			known = append(known, role)
		}
	}
	return known
}

// Bundle holds the rights that idp gave, for its other questions: who may do
// something, and to which things. They may be old: Standing.Heard. Nil: none
// yet. Not to be changed.
func (g *Guard) Bundle() *rights.Bundle {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.bundle
}

// Standing says where the rights of idp stand, for a page about the program's
// health.
func (g *Guard) Standing() Standing {
	g.mu.RLock()
	defer g.mu.RUnlock()
	s := Standing{Mode: g.mode, Trouble: g.trouble}
	if g.bundle != nil {
		at := g.bundle.At
		s.At, s.Heard = &at, age(g.heard, g.clock())
	}
	return s
}

// Manifest is the program's.
func (g *Guard) Manifest() *Manifest { return g.manifest }

type ask struct {
	who    Account
	action string
	thing  []rights.Thing
	now    rights.Now
}

// Check answers: may this account do this, to this thing, now?
//
// thing is what it is done to, and then what that lies in, nearest first; none:
// the whole program. Of now, the guard fills in Time and Heard itself; the rest
// is [idpkit.SignedIn.Now].
//
// From is the address of the person, not of a proxy in between. A program that is
// not sure leaves it out: then no network is met, and nobody gets more by it.
func (g *Guard) Check(who Account, action string, thing []rights.Thing, now rights.Now) Decision {
	if now.From.IsValid() {
		g.knowsWhere.Store(true)
	}
	if m := who.Machine; m != nil {
		who.Sub, who.Chosen, who.Key = m.Sub, "", &rights.Key{Actions: m.Actions}
	}
	now.Time, now.Heard = g.clock(), 0
	a := ask{who, action, thing, now}
	var d Decision
	switch {
	case g.mode == Own || who.Sub == "":
		d = g.own(a)
	case g.mode == Idp:
		d = g.idp(a)
	default:
		d = g.own(a)
		g.compare(d, g.idp(a))
	}
	return g.sayMistakes(d)
}

func (g *Guard) sayMistakes(d Decision) Decision {
	if d.Answer.No == rights.NoSuchAction || d.Answer.No == rights.Mistake {
		g.onceADay("", d.action, "asked for what the manifest does not say: "+d.ForLog())
	}
	return d
}

func (g *Guard) onceADay(person, action, text string) {
	today, key := g.clock()/(24*60*60), [2]string{person, action}
	g.loggedMu.Lock()
	if g.today != today || g.logged == nil {
		g.today, g.logged = today, map[[2]string]bool{}
	}
	known := g.logged[key]
	g.logged[key] = true
	g.loggedMu.Unlock()
	if !known {
		g.log.Warn(text)
	}
}

// own decides by the roles of the program's own database.
func (g *Guard) own(a ask) Decision {
	r := g.manifest.rights // the maps are the manifest's, and only read
	var given []rights.Grant
	for _, role := range a.who.Roles {
		if r.Roles[role] != nil {
			given = append(given, rights.Grant{ID: role, Role: role})
		}
	}
	if slices.Contains(a.who.Also, a.action) {
		only := map[string]bool{a.action: true}
		r.Roles = map[string]map[string]bool{"also:": only}
		for role, actions := range g.manifest.rights.Roles {
			r.Roles[role] = actions
		}
		given = append(given, rights.Grant{ID: "also", Role: "also:"})
	}
	r.People = map[string][]rights.Grant{"": given}
	return g.decision(a, r.Check(rights.Who{Key: a.who.Key, Chosen: a.who.Chosen}, a.action, a.thing, a.now), nil)
}

// idp decides by the roles that idp gave.
func (g *Guard) idp(a ask) Decision {
	g.mu.RLock()
	bundle, heard := g.bundle, g.heard
	g.mu.RUnlock()
	if bundle == nil {
		return g.decision(a, rights.Answer{No: rights.Away}, nil)
	}
	a.now.Heard = age(heard, a.now.Time)
	answer := bundle.Check(rights.Who{Sub: a.who.Sub, Key: a.who.Key, Chosen: a.who.Chosen}, a.action, a.thing, a.now)
	if answer.No == rights.NotLetIn {
		select {
		case g.look <- struct{}{}:
		default:
		}
	}
	return g.decision(a, answer, bundle)
}

func (g *Guard) decision(a ask, answer rights.Answer, bundle *rights.Bundle) Decision {
	thing := make([]string, len(a.thing))
	for i, t := range a.thing {
		thing[i] = t.Kind + ":" + t.ID
	}
	d := Decision{
		Answer: answer, person: a.who.ID, chosen: a.who.Chosen, action: a.action,
		thing: strings.Join(thing, "/"), title: g.manifest.Title(a.action),
	}
	switch g.manifest.rights.Actions[a.action].Level {
	case rights.LevelRead:
		d.scope = "read"
	case rights.LevelChange:
		d.scope = "change"
	}
	if a.who.Key != nil {
		d.by = "key"
	}
	if m := a.who.Machine; m != nil {
		d.by, d.machine = m.kind()+":"+m.ID, true
	}
	if bundle != nil {
		d.help, d.at = bundle.Help, &bundle.At
	}
	return d
}

func (g *Guard) compare(own, idp Decision) {
	a, b := own.Answer, idp.Answer
	// Too old, or not there yet: that says nothing about rights. And the reasons
	// may differ.
	if b.No == rights.Away || (a.Yes == b.Yes && a.Needs == b.Needs) {
		return
	}
	g.onceADay(own.person, own.action, "idp would answer differently: "+idp.ForLog()+" own="+said(a))
}

// Decision is an answer, and what to say about it.
type Decision struct {
	// Answer with its reason. Not for the page.
	Answer rights.Answer

	person, action, thing, title, chosen, by string
	// scope is what an app asks for to do this. Empty: nothing that it could.
	scope   string
	machine bool
	// program: then person is its id.
	program bool
	help    []string
	at      *rights.At
}

// Yes says whether it is one. Everything else is none.
func (d Decision) Yes() bool { return d.Answer.Yes }

// ForPerson is what the person may read. Nothing about rules and networks: that
// could help an attacker. Nil: it is a yes.
func (d Decision) ForPerson() *Refusal {
	if d.Answer.Yes {
		return nil
	}
	r := &Refusal{Code: Refused, Action: d.title, Help: []string{}}
	switch d.Answer.Needs {
	case rights.Again:
		r.Code = Again
	case rights.WithSecondFactor:
		r.Code = SecondFactor
	case rights.WithPasskey:
		r.Code = Passkey
	}
	switch d.Answer.No {
	case rights.Away:
		r.Code = Away
	case rights.PersonOnly, rights.NoProof:
		r.Code = InPerson
	case rights.NotInKey:
		r.Code = Key
		if d.machine {
			r.Name = d.action
		}
	case rights.OtherRole:
		r.Code = OtherRole
	}
	if r.Code == Refused {
		r.Help = append(r.Help, d.help...)
	}
	return r
}

// ForLog is everything, in one line for the program's log. Log where something
// is refused, not where a page asks what to show.
func (d Decision) ForLog() string {
	who := "person="
	if d.program {
		who = "program="
	}
	text := who + web.Clean(d.person) + " action=" + web.Clean(d.action)
	if d.thing != "" {
		text += " thing=" + web.Clean(d.thing)
	}
	if d.by != "" {
		text += " by=" + web.Clean(d.by)
	}
	if d.chosen != "" {
		text += " as=" + web.Clean(d.chosen)
	}
	text += " answer=" + said(d.Answer)
	if d.at != nil {
		text += " rights=" + d.at.String()
	}
	return text
}

func said(a rights.Answer) string {
	a.By, a.Rule = web.Clean(a.By), web.Clean(a.Rule)
	return a.String()
}

// Refusal is what the person may read about a no. As JSON for a web app that has
// words of its own, or as an English sentence.
type Refusal struct {
	// Code says what kind of no it is.
	Code Code `json:"code"`
	// Action is its title. Empty: the program has none for it.
	Action string `json:"action"`
	// Help names who can help. Empty: nobody is known.
	Help []string `json:"help"`
	// Name is the action in the manifest, for a [Machine] whose key was not made
	// for it: an agent can ask its owner for it at idp.
	Name string `json:"name,omitempty"`
}

// Code says what kind of no it is, as far as the person may know.
type Code string

const (
	// Refused: they lack the right.
	Refused Code = "refused"
	// Away: idp was not heard for too long.
	Away Code = "away"
	// InPerson: not by a key, an agent or a program.
	InPerson Code = "in_person"
	// Key: it was not made for it.
	Key Code = "key"
	// OtherRole: another role of theirs has it, not the one that they chose.
	OtherRole Code = "other_role"
	// Again: once they have signed in again.
	Again Code = "again"
	// SecondFactor: once they have signed in again with one.
	SecondFactor Code = "second_factor"
	// Passkey: once they have signed in again with one.
	Passkey Code = "passkey"
)

func (r *Refusal) String() string {
	what := "“" + r.Action + "”"
	if r.Action == "" {
		what = "this"
	}
	var text string
	switch r.Code {
	case Away:
		text = "Rights cannot be checked at the moment. Try again later."
	case InPerson:
		text = "No key and no agent can do " + what + ", only a person."
	case Key:
		if r.Name != "" {
			what += " (" + r.Name + ")"
		}
		text = "This key was not made for " + what + "."
	case OtherRole:
		text = "This needs " + what + ", from another of your roles."
		if r.Action == "" {
			text = "This belongs to another of your roles."
		}
	case Again:
		text = "Sign in again for " + what + "."
	case SecondFactor:
		text = "Sign in again with a second factor for " + what + "."
	case Passkey:
		text = "Sign in again with a passkey for " + what + "."
	default:
		text = "This needs " + what + "."
		if r.Action == "" {
			text = "You may not do this."
		}
	}
	switch n := len(r.Help); n {
	case 0:
	case 1:
		text += " " + r.Help[0] + " can help."
	default:
		text += " " + strings.Join(r.Help[:n-1], ", ") + " or " + r.Help[n-1] + " can help."
	}
	return text
}

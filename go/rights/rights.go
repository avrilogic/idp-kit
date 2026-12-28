// Package rights says whether somebody may do something in a program, by the
// rights that idp gave.
//
// Three sentences carry it. Nothing said means no. Roles allow, rules only take
// away, so no order matters. What is not known is not met.
//
// It is a closed form and no language: the conditions are a short list, and so
// every question has an exact answer by trying all cases. The Rust crate
// idp-rights answers the same cases in the same way.
package rights

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
)

// Level says what an action does if the wrong person does it once.
type Level int

const (
	// LevelRead: they saw something.
	LevelRead Level = iota + 1
	// LevelChange: something is different.
	LevelChange
	// LevelManage: others get rights, secrets or money move, or the whole program breaks.
	LevelManage
)

// Factor is what somebody signed in with. A passkey is a second factor as well.
type Factor int

const (
	// Unknown is never enough for anything.
	Unknown Factor = iota
	// Password only, or another service.
	Password
	// SecondFactor: a password and a code.
	SecondFactor
	// Passkey is the best there is.
	Passkey
)

// Need is how somebody has to sign in once more. Each includes the one before.
type Need int

const (
	// Nothing is needed.
	Nothing Need = iota
	// Again, as they like.
	Again
	// WithSecondFactor asks for a second factor.
	WithSecondFactor
	// WithPasskey asks for a passkey.
	WithPasskey
)

func (n Need) String() string {
	return [...]string{"nothing", "again", "second_factor", "passkey"}[n]
}

// ParseNeed reads "again", "second_factor" or "passkey".
func ParseNeed(word string) (Need, error) {
	for _, n := range []Need{Again, WithSecondFactor, WithPasskey} {
		if n.String() == word {
			return n, nil
		}
	}
	return Nothing, errors.New("again, second_factor or passkey")
}

// Met says whether somebody has signed in like this, and lately.
func (n Need) Met(now Now) bool {
	limit := int64(lately)
	enough := map[Need]Factor{WithSecondFactor: SecondFactor, WithPasskey: Passkey}[n]
	return n == Nothing || (now.With >= enough && now.meets(Condition{Within: &limit}))
}

// Action is one thing that can be done in a program.
type Action struct {
	Level Level
	// On holds the kinds of things it is done to; empty: the whole program.
	On []string
	// Proof is what it asks for besides the right: Nothing, Again or WithSecondFactor.
	Proof Need
	// PersonOnly: never by a key, an agent or a program.
	PersonOnly bool
}

// Thing is one thing in a program.
type Thing struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// Grant gives somebody a role.
type Grant struct {
	ID   string
	Role string
	// Until: holds before this second and not from it on. Nil: no end.
	Until *int64
	// On: for this thing and what lies in it. Nil: the whole program.
	On *Thing
}

// Rule takes away: whom it concerns may not do this, unless one condition is met.
type Rule struct {
	ID string
	// Everybody; or Keys: what has no person in front of it, so agents and programs
	// that ask for themselves as well, and not the owners in person; or People.
	Everybody, Keys bool
	People          map[string]bool
	// Everything, or From a level on, or these Actions.
	Everything bool
	From       Level
	Actions    map[string]bool
	// Unless one of these is met. None: never.
	Unless []Condition
}

// Condition lifts a rule. Exactly one field is set. What is not known is not met.
type Condition struct {
	Networks []netip.Prefix
	With     Factor
	Within   *int64
}

// Rights is everything that counts in one program.
type Rights struct {
	// FreshManage and FreshOther: how old this may be, in seconds, for what
	// manages and for everything.
	FreshManage, FreshOther int64
	Actions                 map[string]Action
	// Things holds the kinds of things, and what each lies in.
	Things map[string][]string
	// Roles may name actions that are not there (any more): nobody can do them.
	Roles map[string]map[string]bool
	// Everyone holds the roles of whoever may use the program.
	Everyone []string
	// People holds whoever may use the program, with what they were given.
	People map[string][]Grant
	Rules  []Rule
}

// Who asks.
type Who struct {
	// Sub is the person, or the owner of the key.
	Sub string
	// Key: by a key or an agent, made for these actions at most, or for All.
	Key *Key
	// Chosen: they chose to use this role alone, out of [Rights.Choices]. It only
	// takes away: the answer is as if it were all that they were given. A role
	// that they do not have gives nothing. Empty: none is chosen.
	Chosen string
}

// Key is what a key was made for.
type Key struct {
	All     bool
	Actions []string
}

// Now holds the circumstances. What is not known is left out, and left out
// means not met.
type Now struct {
	// Time in seconds since 1970.
	Time int64
	// Heard: so many seconds ago idp said that the rights are still these.
	Heard int64
	// From is where the person is.
	From netip.Addr
	// SignedIn: so many seconds ago.
	SignedIn *int64
	// With this.
	With Factor
}

// Reason says why not.
type Reason string

const (
	// Away: the rights are too old, idp has not been heard for too long.
	Away Reason = "away"
	// NoSuchAction: the program has no such action.
	NoSuchAction Reason = "unknown"
	// Mistake: the program asked in a way that its manifest does not allow.
	Mistake Reason = "mistake"
	// NotLetIn: they may not use the program.
	NotLetIn Reason = "not_let_in"
	// PersonOnly: only in person, never by a key or a program.
	PersonOnly Reason = "person_only"
	// NotInKey: the key was not made for it.
	NotInKey Reason = "key"
	// Missing: no role of theirs contains it.
	Missing Reason = "missing"
	// OtherRole: the role that they chose does not contain it, but another of
	// theirs does.
	OtherRole Reason = "other_role"
	// ByRule: a rule, and signing in again would not help.
	ByRule Reason = "rule"
	// NoProof: it asks for a proof that neither a key nor a program can give.
	NoProof Reason = "proof"
)

// Answer to: may they? Exactly one of Yes, Needs and No says something.
type Answer struct {
	Yes bool
	// By is the grant, or the role that everyone has.
	By string
	// Needs: yes, once they have signed in again in this way.
	Needs Need
	// No says why not.
	No Reason
	// Rule that stands behind Needs or No, if it was one.
	Rule string
}

func (a Answer) String() string {
	text := "no:" + string(a.No)
	switch {
	case a.Yes:
		return "yes:" + a.By
	case a.Needs != Nothing:
		text = "needs:" + a.Needs.String()
	}
	if a.Rule != "" {
		text += ":" + a.Rule
	}
	return text
}

const (
	// lately: so long a sign-in is.
	lately = 15 * 60
	// clocks: two are never quite the same. Somebody who has just signed in at
	// idp may have done so a moment from now by the clock of the program.
	clocks = 60
)

// asks is whoever asks, as far as the answer depends on it.
type asks struct {
	Who
	// program: it asks for itself. Then Sub, Key and Chosen say nothing.
	program bool
	// given is what they were given, and in whether they may use the program.
	given []Grant
	in    bool
}

// inPerson: nobody else can sign in, once more or at all.
func (a asks) inPerson() bool { return !a.program && a.Key == nil }

func (r *Rights) somebody(who Who) asks {
	given, in := r.People[who.Sub]
	return asks{Who: who, given: given, in: in}
}

// AsProgram asks for another program, that comes for itself and not in place of a
// person. It has what it was given by name and nothing else, also not what
// everyone has.
type AsProgram struct {
	rights *Rights
	asks   asks
}

// ForProgram is for the questions of another one. Nil: it was given nothing here,
// and so it is not let in.
func (r *Rights) ForProgram(known *Known) AsProgram {
	p := AsProgram{rights: r, asks: asks{program: true}}
	if known != nil {
		p.asks.given, p.asks.in = known.Given, true
	}
	return p
}

// Check answers: may it do this, to this thing, now? As [Rights.Check].
func (p AsProgram) Check(action string, thing []Thing, now Now) Answer {
	return p.rights.check(p.asks, action, thing, now)
}

// Which answers: for which things may it do this now? As [Rights.Which].
func (p AsProgram) Which(action string, now Now) (all bool, these []Thing, answer Answer) {
	return p.rights.which(p.asks, action, now)
}

// Check answers: may they do this, to this thing, now?
//
// thing is what it is done to, and then what that lies in, nearest first; none:
// the whole program.
func (r *Rights) Check(who Who, action string, thing []Thing, now Now) Answer {
	return r.check(r.somebody(who), action, thing, now)
}

func (r *Rights) check(who asks, action string, thing []Thing, now Now) Answer {
	if no := r.before(action, now); no != "" {
		return Answer{No: no}
	}
	if !r.wellAsked(r.Actions[action], thing) {
		return Answer{No: Mistake}
	}
	if no := r.person(who, action); no != "" {
		return Answer{No: no}
	}
	by, found := r.has(who, action, thing, now.Time)
	if !found {
		return Answer{No: r.lacks(who, func(all asks) bool {
			_, has := r.has(all, action, thing, now.Time)
			return has
		})}
	}
	if stands := r.after(who, action, now); stands != (Answer{}) {
		return stands
	}
	return Answer{Yes: true, By: by}
}

// Which answers: for which things may they do this now? To filter a list: a
// thing is allowed if it, or one that it lies in, is among them. If all is
// true, every thing is. The answer says why nothing is, and is a yes otherwise.
func (r *Rights) Which(who Who, action string, now Now) (all bool, these []Thing, answer Answer) {
	return r.which(r.somebody(who), action, now)
}

func (r *Rights) which(who asks, action string, now Now) (all bool, these []Thing, answer Answer) {
	if no := r.before(action, now); no != "" {
		return false, nil, Answer{No: no}
	}
	if no := r.person(who, action); no != "" {
		return false, nil, Answer{No: no}
	}
	whole := len(r.Actions[action].On) == 0
	r.grants(who, action, now.Time, func(_ string, on *Thing) bool {
		if on == nil {
			all = true
		} else if !whole && !slices.Contains(these, *on) {
			these = append(these, *on)
		}
		return true
	})
	if !all && len(these) == 0 {
		return false, nil, Answer{No: r.lacks(who, func(all asks) (has bool) {
			r.grants(all, action, now.Time, func(_ string, on *Thing) bool {
				has = on == nil || !whole
				return !has
			})
			return has
		})}
	}
	if stands := r.after(who, action, now); stands != (Answer{}) {
		return false, nil, stands
	}
	if all {
		these = nil
	}
	return all, these, Answer{Yes: true}
}

// Who answers: who may do this to this thing, in person and as far as it
// depends on them alone? A rule that they can satisfy does not take them out.
func (r *Rights) Who(action string, thing []Thing, time int64) []string {
	var may []string
	for sub := range r.People {
		who := r.somebody(Who{Sub: sub})
		answer := r.check(who, action, thing, Now{Time: time})
		open := answer.Yes || answer.Needs != Nothing
		if answer.No == ByRule {
			open = !slices.ContainsFunc(r.Rules, func(rule Rule) bool {
				return len(rule.Unless) == 0 && r.concerns(rule, who, action)
			})
		}
		if open {
			may = append(may, sub)
		}
	}
	slices.Sort(may)
	return may
}

// Choices answers: of which roles can they choose one to use alone, the widest
// first? Their own, and those that lie in one of them. What everyone has counts
// with each of them, and is no choice for whoever has nothing else.
func (r *Rights) Choices(sub string, time int64) []string {
	var given []string
	for _, g := range r.People[sub] {
		if g.holds(time) {
			given = append(given, g.Role)
		}
	}
	return r.ChoicesOf(given...)
}

// ChoicesOf answers the same for somebody who has these roles.
func (r *Rights) ChoicesOf(given ...string) []string {
	var all []string
	for name, actions := range r.Roles {
		// An empty one lies in every other: that is no choice.
		if slices.Contains(given, name) || len(actions) > 0 && slices.ContainsFunc(given, func(role string) bool {
			return r.liesIn(name, role)
		}) {
			all = append(all, name)
		}
	}
	slices.SortFunc(all, func(a, b string) int {
		return cmp.Or(len(r.Roles[b])-len(r.Roles[a]), cmp.Compare(a, b))
	})
	return all
}

// liesIn says whether this role contains nothing that the other does not.
func (r *Rights) liesIn(role, other string) bool {
	inner, known := r.Roles[role]
	outer, there := r.Roles[other]
	if !known || !there {
		return false
	}
	for action := range inner {
		if !outer[action] {
			return false
		}
	}
	return true
}

// has says by what somebody has this action for this thing.
func (r *Rights) has(who asks, action string, thing []Thing, time int64) (by string, found bool) {
	r.grants(who, action, time, func(id string, on *Thing) bool {
		if on == nil || slices.Contains(thing, *on) {
			by, found = id, true
		}
		return !found
	})
	return by, found
}

// lacks says why somebody does not have it: maybe only for what they chose.
func (r *Rights) lacks(who asks, has func(asks) bool) Reason {
	if who.Chosen == "" {
		return Missing
	}
	who.Chosen = ""
	if has(who) {
		return OtherRole
	}
	return Missing
}

// before has to be in order before anybody looks at the person.
func (r *Rights) before(action string, now Now) Reason {
	known, ok := r.Actions[action]
	limit := r.FreshOther
	if ok && known.Level == LevelManage {
		limit = min(limit, r.FreshManage)
	}
	// A clock that was set back makes the rights old, not new.
	if now.Heard < 0 || now.Heard > limit {
		return Away
	}
	if !ok {
		return NoSuchAction
	}
	return ""
}

// person has to be in order before anybody looks for a role.
func (r *Rights) person(who asks, action string) Reason {
	if !who.in {
		return NotLetIn
	}
	if r.Actions[action].PersonOnly && !who.inPerson() {
		return PersonOnly
	}
	if who.Key != nil && !who.Key.All && !slices.Contains(who.Key.Actions, action) {
		return NotInKey
	}
	return ""
}

// grants tells everything that gives somebody this action, and for which thing,
// until tell returns false. What was given to them comes first.
func (r *Rights) grants(who asks, action string, time int64, tell func(id string, on *Thing) bool) {
	if !who.in {
		// Whoever is not let in has not even what everyone has.
		return
	}
	// With a choice, a grant counts as far as that role lies in it.
	gives := func(role string) bool {
		if who.Chosen == "" {
			return r.Roles[role][action]
		}
		return r.Roles[who.Chosen][action] && r.liesIn(who.Chosen, role)
	}
	for _, g := range who.given {
		if g.holds(time) && gives(g.Role) && !tell(g.ID, g.On) {
			return
		}
	}
	if who.program {
		return // it is not everyone
	}
	for _, role := range r.Everyone {
		if r.Roles[role][action] && !tell(role, nil) {
			return
		}
	}
}

func (g Grant) holds(time int64) bool { return g.Until == nil || time < *g.Until }

// after is what can still stand in the way of somebody who has the role. The
// empty answer: nothing.
func (r *Rights) after(who asks, action string, now Now) Answer {
	alone := !who.inPerson()
	if alone {
		// Whatever is said about an owner, a key proves nothing, and a program has
		// nobody who could.
		now.SignedIn, now.With = nil, Unknown
	}
	var needs, no Answer
	need := func(n Need, rule string) {
		if needs.Needs < n {
			needs = Answer{Needs: n, Rule: rule}
		}
	}
	for _, rule := range r.Rules {
		if !r.concerns(rule, who, action) || slices.ContainsFunc(rule.Unless, now.meets) {
			continue
		}
		// The easiest that would do.
		easiest := Nothing
		for _, c := range rule.Unless {
			if n := c.proof(); n != Nothing && (easiest == Nothing || n < easiest) {
				easiest = n
			}
		}
		if easiest != Nothing && !alone {
			need(easiest, rule.ID)
		} else if no == (Answer{}) {
			no = Answer{No: ByRule, Rule: rule.ID}
		}
	}
	if no != (Answer{}) {
		return no
	}
	if proof := r.Actions[action].Proof; proof != Nothing {
		met := proof.Met(now)
		if !met && alone {
			return Answer{No: NoProof}
		}
		if !met {
			need(proof, "")
		}
	}
	return needs
}

func (r *Rights) concerns(rule Rule, who asks, action string) bool {
	named := !who.program && rule.People[who.Sub]
	if !rule.Everybody && !named && !(rule.Keys && !who.inPerson()) {
		return false
	}
	if rule.Everything || rule.Actions[action] {
		return true
	}
	return rule.From != 0 && r.Actions[action].Level >= rule.From
}

// wellAsked: for the whole program, or for a thing of the right kind that says
// what it lies in, up to the top.
func (r *Rights) wellAsked(action Action, thing []Thing) bool {
	if len(thing) == 0 {
		return len(action.On) == 0
	}
	if !slices.Contains(action.On, thing[0].Kind) {
		return false
	}
	for i, t := range thing {
		liesIn, known := r.Things[t.Kind]
		if !known || t.ID == "" {
			return false
		}
		if i+1 == len(thing) {
			return len(liesIn) == 0
		}
		if !slices.Contains(liesIn, thing[i+1].Kind) {
			return false
		}
	}
	return true
}

func (now Now) meets(c Condition) bool {
	switch {
	case c.With != Unknown:
		return now.With >= c.With
	case c.Within != nil:
		return now.SignedIn != nil && *now.SignedIn >= -clocks && *now.SignedIn <= *c.Within
	}
	// An IPv4 address written as IPv6 is the IPv4 address.
	from := now.From.Unmap()
	return slices.ContainsFunc(c.Networks, func(p netip.Prefix) bool { return p.Contains(from) })
}

// proof is how somebody could satisfy it by signing in once more.
func (c Condition) proof() Need {
	switch {
	case c.With == Passkey:
		return WithPasskey
	case c.With == SecondFactor:
		return WithSecondFactor
	case c.With == Password, c.Within != nil:
		return Again
	}
	return Nothing
}

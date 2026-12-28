package guard

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"code.jeanavril.com/jean/idp-kit/go/internal/token"
	"code.jeanavril.com/jean/idp-kit/go/internal/web"
	"code.jeanavril.com/jean/idp-kit/go/rights"
)

const (
	// machineWaits: so long a request with a key that is not known here waits for
	// idp.
	machineWaits = 5 * time.Second
	// usedAtOnce: so many keys idp reads in one question.
	usedAtOnce = 1000
)

// Machine is an agent or a script that came with a key of idp, or an app that
// somebody connected there. It acts for its owner and may do no more than they,
// and of that only what the key was made for.
type Machine struct {
	// ID is that of the key. It is no secret.
	ID string
	// Sub is whose it is, at idp. Who has no account in the program that is
	// connected with it gets a no.
	Sub string
	// Name is what the owner calls it.
	Name string
	// Agent: an AI works with it, not a script.
	Agent bool
	// Actions are all that the key was made for.
	Actions []string
}

func (m *Machine) kind() string {
	if m.Agent {
		return "agent"
	}
	return "script"
}

// By is who did it, for the program's own log: "Jean (agent: claude)". Keep ID
// and Sub beside it, names change.
func (m *Machine) By(person string) string {
	return web.Clean(person) + " (" + m.kind() + ": " + web.Clean(m.Name) + ")"
}

// KeyRefused says why a key is not good here. Nothing of its secret is in it.
type KeyRefused struct {
	// Reason is one line for the program's log.
	Reason string
	// Away: that cannot be said without idp. The key may be good, whoever sent it
	// must not throw it away.
	Away bool
}

func (r *KeyRefused) String() string { return r.Reason }

// Status is the one of the answer: 401, with [Challenge], or 503.
func (r *KeyRefused) Status() int {
	if r.Away {
		return http.StatusServiceUnavailable
	}
	return http.StatusUnauthorized
}

// Machine says who comes with this Authorization header. Ask it first of all.
//
// Both nil: there is no key of idp in it, and the session counts as always, with
// its protection against requests from other sites. With a Machine that is not
// needed: no browser sends the header by itself. Give no cookie then, and put it
// into [Account.Machine].
//
// It asks idp, for five seconds at most, only if the key is not known here: it
// may be a minute old. That happens once a second at most, for all together.
func (g *Guard) Machine(ctx context.Context, authorization string) (*Machine, *KeyRefused) {
	text := tokenOf(authorization)
	if !token.Claims(text) {
		return nil, nil
	}
	sort, id, ok := token.Read(text)
	switch {
	case !ok:
		return nil, &KeyRefused{Reason: "no key of idp: a letter is wrong, or some are missing"}
	case sort == token.Refresh:
		return nil, &KeyRefused{Reason: "a refresh token is good at idp alone"}
	case g.mode == Own:
		return nil, &KeyRefused{Reason: "the program's own rights count, and they know no key of idp"}
	}
	hash := sha256.Sum256([]byte(text))
	m, refused, ask := g.knows(id, hash)
	if ask {
		if !g.askNow(ctx) {
			return nil, &KeyRefused{Reason: "key " + id + " is not known here, and idp does not answer", Away: true}
		}
		m, refused, _ = g.knows(id, hash)
	}
	if m != nil {
		g.use(used{keys: []string{id}})
	}
	return m, refused
}

// tokenOf is the text of a header that brings one. Empty: it does not.
func tokenOf(authorization string) string {
	scheme, text, _ := strings.Cut(strings.TrimSpace(authorization), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(text)
}

// knows looks into the copy. With ask, a newer one may say something else.
func (g *Guard) knows(id string, hash [32]byte) (m *Machine, refused *KeyRefused, ask bool) {
	g.mu.RLock()
	bundle, heard := g.bundle, g.heard
	g.mu.RUnlock()
	now := g.clock()
	if bundle == nil {
		return nil, &KeyRefused{Reason: "no rights of idp are here yet", Away: true}, true
	}
	if old := age(heard, now); old < 0 || old > bundle.FreshOther {
		return nil, &KeyRefused{Reason: "idp was not heard for too long", Away: true}, false
	}
	key, known := bundle.Issued[id]
	if !known {
		return nil, &KeyRefused{Reason: "key " + id + " is not known"}, true
	}
	var is *rights.IssuedSecret
	for i := range key.Secrets {
		if subtle.ConstantTimeCompare(key.Secrets[i].Hash[:], hash[:]) == 1 {
			is = &key.Secrets[i]
		}
	}
	over := func(until *int64) bool { return until != nil && now >= *until }
	switch {
	case is == nil:
		return nil, &KeyRefused{Reason: "this is not the secret of key " + id}, true
	case over(key.Until):
		return nil, &KeyRefused{Reason: "key " + id + " has ended"}, false
	case over(is.Until):
		return nil, &KeyRefused{Reason: "key " + id + " has another secret by now"}, false
	}
	return &Machine{ID: id, Sub: key.Sub, Name: key.Name, Agent: key.Agent, Actions: slices.Clone(key.Actions)}, nil, false
}

// round is one question to idp for everybody who waits for it.
type round struct {
	wanted, answered chan struct{}
	once             sync.Once
	// good: idp has answered. To be read once answered is closed.
	good bool
}

func newRound() *round {
	return &round{wanted: make(chan struct{}), answered: make(chan struct{})}
}

func (r *round) isWanted() bool {
	select {
	case <-r.wanted:
		return true
	default:
		return false
	}
}

// want: somebody cannot wait for the end of the question before.
func (r *round) want() { r.once.Do(func() { close(r.wanted) }) }

func (r *round) answer(good bool) {
	r.good = good
	close(r.answered)
}

// askNow waits until idp was asked once more. False: it did not answer.
func (g *Guard) askNow(ctx context.Context) bool {
	if g.ways.Now() == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, machineWaits)
	defer cancel()
	next := g.next.Load()
	next.want()
	select {
	case <-next.answered:
		return next.good
	case <-ctx.Done():
		return false
	}
}

// used is what was in use, by its ids, each once and in order.
type used struct{ keys, programs []string }

func together(a, b []string) []string {
	return slices.Compact(slices.Sorted(slices.Values(slices.Concat(a, b))))
}

// use: idp is told that these are in use, with the next question.
func (g *Guard) use(more used) {
	g.usedMu.Lock()
	defer g.usedMu.Unlock()
	g.used = used{together(g.used.keys, more.keys), together(g.used.programs, more.programs)}
}

func (g *Guard) takeUsed() used {
	g.usedMu.Lock()
	defer g.usedMu.Unlock()
	some := func(all *[]string) []string {
		most := min(len(*all), usedAtOnce)
		some := (*all)[:most:most]
		*all = (*all)[most:]
		return some
	}
	return used{some(&g.used.keys), some(&g.used.programs)}
}

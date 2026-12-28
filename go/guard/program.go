package guard

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
	"code.jeanavril.com/jean/idp-kit/go/rights"
)

const (
	// maxProof: bytes of a proof. Ours have under 500.
	maxProof = 4096
	// sweptEvery: so often what is over is forgotten, in seconds.
	sweptEvery = 60
)

// Caller is who comes with a header. At most one of the two is there. None: it is
// nobody whom idp knows, and the session counts as always, with its protection
// against requests from other sites.
type Caller struct {
	// Machine is an agent or a script, in place of a person.
	Machine *Machine
	// Program is another program, for itself.
	Program *Program
}

// Program is another one that proved who it is. There is no person behind it, so
// it has no account here either: which data it reaches, the program has to say
// itself. What it may do with them, [Guard.CheckProgram] says.
type Program struct {
	// ID is its name at idp. It stays the same.
	ID string
	// Name is what it is called there.
	Name string
}

// By is who did it, for the program's own log: "Digest (program)". Keep ID beside
// it, names change.
func (p *Program) By() string { return web.Clean(p.Name) + " (program)" }

// proof is what a program signed for one call. Nobody has looked yet whether it
// is true.
type proof struct {
	text, from, about, to, number string
	made, ends                    int64
}

func part(text string) map[string]any {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil {
		return nil
	}
	var said map[string]any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&said) != nil || d.More() {
		return nil
	}
	return said
}

// isProof says whether a text says that it is one. If not, it is somebody else's.
func isProof(text string) bool {
	header, _, _ := strings.Cut(text, ".")
	return part(header)["typ"] == web.ForPrograms
}

// readProof: nil if it cannot be read.
func readProof(text string) *proof {
	parts := strings.Split(text, ".")
	if len(text) > maxProof || len(parts) != 3 {
		return nil
	}
	header, said := part(parts[0]), part(parts[1])
	for _, strange := range []string{"crit", "b64"} {
		// Whoever asks for something that we do not know does not mean us.
		if _, there := header[strange]; there {
			return nil
		}
	}
	p, fine := &proof{text: text}, true
	for name, into := range map[string]*string{"iss": &p.from, "sub": &p.about, "aud": &p.to, "jti": &p.number} {
		*into, _ = said[name].(string)
		fine = fine && *into != ""
	}
	for name, into := range map[string]*int64{"iat": &p.made, "exp": &p.ends} {
		number, _ := said[name].(json.Number)
		var err error
		*into, err = number.Int64()
		fine = fine && err == nil
	}
	if !fine {
		return nil
	}
	return p
}

func (p *proof) isSignedBy(known *rights.Known) bool {
	signed, err := jose.ParseSignedCompact(p.text, []jose.SignatureAlgorithm{jose.ES256})
	return err == nil && slices.ContainsFunc(known.Keys, func(key *ecdsa.PublicKey) bool {
		_, err := signed.Verify(key)
		return err == nil
	})
}

// wrong is what is wrong with it, though the right one signed it. Empty: nothing.
func (p *proof) wrong(audience string, now int64) string {
	says := ""
	switch {
	case p.about != p.from:
		says = "says that it is " + web.Clean(p.about)
	case p.to != audience:
		says = "is for " + web.Clean(p.to) + ", not for this program"
	case p.made > now+clocks:
		says = "comes from the future: one of the two clocks is wrong"
	case p.ends <= now-clocks:
		says = "is over, or one of the two clocks is wrong"
	case p.ends > p.made+web.ForProgramsLength:
		says = "is good for longer than a minute"
	default:
		return ""
	}
	return "the proof of program " + web.Clean(p.from) + " " + says
}

// seen holds the proofs that were used, until they are over in any case.
type seen struct {
	mu    sync.Mutex
	until map[[32]byte]int64
	swept int64
}

// firstTime: false if it was there before.
func (s *seen) firstTime(p *proof, now int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if since := now - s.swept; s.until == nil || since < 0 || since >= sweptEvery {
		if s.until == nil {
			s.until = map[[32]byte]int64{}
		}
		maps.DeleteFunc(s.until, func(_ [32]byte, until int64) bool { return until <= now })
		s.swept = now
	}
	number := sha256.Sum256([]byte(p.from + "\n" + p.number))
	_, before := s.until[number]
	s.until[number] = p.ends + clocks
	return !before
}

// TakesPrograms says that from now on other programs may come as well, each with
// the roles that it was given at idp: [Guard.Caller], [Guard.CheckProgram]. idp
// offers this program for such roles only once it has heard that. It returns the
// guard.
//
// It counts with [Compare] as with [Idp]: the program has no rights of its own for
// them to compare with. With [Own] none gets in.
func (g *Guard) TakesPrograms() *Guard {
	g.takesPrograms.Store(true)
	// idp hears it at once.
	if next := g.next.Load(); next != nil {
		next.want()
	}
	return g
}

// Caller says who comes with this Authorization header: [Guard.Machine] for a
// program that takes other programs in as well. Ask it first of all.
//
// No browser sends such a header by itself, so whoever is known by it needs no
// protection against requests from other sites. Give no cookie then. If the key or
// the proof is refused, the session does not count either.
//
// It asks idp, for five seconds at most, only if the key or the program is not
// known here. That happens once a second at most, for all together.
func (g *Guard) Caller(ctx context.Context, authorization string) (Caller, *KeyRefused) {
	text := tokenOf(authorization)
	if !isProof(text) {
		m, refused := g.Machine(ctx, authorization)
		return Caller{Machine: m}, refused
	}
	if g.mode == Own {
		return Caller{}, &KeyRefused{Reason: "the program's own rights count, and they know no other program"}
	}
	if !g.takesPrograms.Load() {
		return Caller{}, &KeyRefused{Reason: "this program takes no others in"}
	}
	brought := readProof(text)
	if brought == nil {
		return Caller{}, &KeyRefused{Reason: "a proof that cannot be read"}
	}
	program, refused, ask := g.recognises(brought)
	if ask {
		if !g.askNow(ctx) {
			from := web.Clean(brought.from)
			return Caller{}, &KeyRefused{Reason: "program " + from + ", or this key of it, is not known here, and idp does not answer", Away: true}
		}
		program, refused, _ = g.recognises(brought)
	}
	if refused != nil {
		return Caller{}, refused
	}
	if !g.seen.firstTime(brought, time.Now().Unix()) {
		return Caller{}, &KeyRefused{Reason: "the proof of program " + web.Clean(program.ID) + " was used before"}
	}
	g.use(used{programs: []string{program.ID}})
	return Caller{Program: program}, nil
}

// recognises looks into the copy. With ask, a newer one may say something else.
func (g *Guard) recognises(p *proof) (program *Program, refused *KeyRefused, ask bool) {
	g.mu.RLock()
	bundle, heard := g.bundle, g.heard
	g.mu.RUnlock()
	if bundle == nil {
		return nil, &KeyRefused{Reason: "no rights of idp are here yet", Away: true}, true
	}
	if old := age(heard, g.clock()); old < 0 || old > bundle.FreshOther {
		return nil, &KeyRefused{Reason: "idp was not heard for too long", Away: true}, false
	}
	known := bundle.Programs.All[p.from]
	switch {
	case known == nil:
		return nil, &KeyRefused{Reason: "program " + web.Clean(p.from) + " is not known here"}, true
	case !p.isSignedBy(known):
		// It may have been connected anew a moment ago.
		return nil, &KeyRefused{Reason: "this is not signed by program " + web.Clean(p.from)}, true
	}
	if wrong := p.wrong(bundle.Programs.Audience, time.Now().Unix()); wrong != "" {
		return nil, &KeyRefused{Reason: wrong}, false
	}
	return &Program{ID: p.from, Name: known.Name}, nil, false
}

// CheckProgram answers: may this program do this, to this thing, now? As
// [Guard.Check]; of now only From counts, the address that the program comes from.
//
// It says nothing about whose data that are.
func (g *Guard) CheckProgram(program *Program, action string, thing []rights.Thing, now rights.Now) Decision {
	if now.From.IsValid() {
		g.knowsWhere.Store(true)
	}
	now.Time, now.Heard = g.clock(), 0
	a := ask{Account{ID: program.ID}, action, thing, now}
	g.mu.RLock()
	bundle, heard := g.bundle, g.heard
	g.mu.RUnlock()
	answer := rights.Answer{No: rights.Away}
	if bundle != nil {
		a.now.Heard = age(heard, a.now.Time)
		answer = bundle.ForProgram(bundle.Programs.All[program.ID]).Check(action, thing, a.now)
	}
	d := g.decision(a, answer, bundle)
	d.program = true
	return g.sayMistakes(d)
}

// Programs are the others that have a role here, in the order of their ids: for
// the page on which somebody says which data each of them reaches.
func (g *Guard) Programs() []*Program {
	bundle, all := g.Bundle(), []*Program{}
	if bundle == nil {
		return all
	}
	for _, id := range slices.Sorted(maps.Keys(bundle.Programs.All)) {
		all = append(all, &Program{ID: id, Name: bundle.Programs.All[id].Name})
	}
	return all
}

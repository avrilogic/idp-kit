package oidctest

import (
	"slices"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

// Other programs at the provider for tests, that come for themselves.

type programs struct {
	all  map[string]*other
	used []string
}

type other struct {
	key   *web.Key
	roles []string
}

func ownKey() *web.Key {
	key, err := web.NewKey()
	must(err)
	return key
}

// wire is how the bundle says it.
func (o programs) wire() map[string]any {
	all := map[string]any{}
	for id, p := range o.all {
		roles := []any{}
		for _, role := range p.roles {
			roles = append(roles, map[string]string{"id": id + "-" + role, "role": role})
		}
		all[id] = map[string]any{"name": id, "keys": []any{p.key.Public()}, "roles": roles}
	}
	return all
}

// audience is how the program is called in what others sign for it.
func (p *Provider) audience() string { return p.issuer + "/programs/" + ClientID }

func (p *Provider) changesPrograms(f func(all map[string]*other)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f(p.programs.all)
	p.given.version++
	p.given.ring()
}

// GiveProgram gives another program, that is called by its id, these roles in
// this one, and no others from now on.
func (p *Provider) GiveProgram(id string, roles ...string) {
	p.changesPrograms(func(all map[string]*other) {
		if all[id] == nil {
			all[id] = &other{key: ownKey()}
		}
		all[id].roles = roles
	})
}

// TakeProgram takes them all, and with them the program.
func (p *Provider) TakeProgram(id string) {
	p.changesPrograms(func(all map[string]*other) { delete(all, id) })
}

// ConnectProgramAnew connects the other program anew: it has another key, and the
// same roles.
func (p *Provider) ConnectProgramAnew(id string) {
	p.changesPrograms(func(all map[string]*other) { all[id].key = ownKey() })
}

// Proof is what the other program sends to this one as Authorization, for one
// call.
func (p *Provider) Proof(id string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	signed, err := p.programs.all[id].key.ForProgram(id, p.audience())
	must(err)
	return "Bearer " + signed
}

// ProgramsUsed are the ids of the programs that this one said have come, in the
// order in which it did, each time.
func (p *Provider) ProgramsUsed() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.programs.used)
}

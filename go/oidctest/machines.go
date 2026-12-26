package oidctest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"slices"
	"time"

	"code.jeanavril.com/jean/idp-kit/go/internal/token"
)

// The keys that people made at the provider for tests, for agents and scripts.

const agentsPath = "/.well-known/oauth-authorization-server/agents"

// Machine is what somebody made a key for.
type Machine struct {
	// Sub is whose it is, and Name what they call it.
	Sub, Name string
	// Agent: an AI works with it, not a script.
	Agent bool
	// Actions are all that it was made for.
	Actions []string
	// Until it is good; zero: it does not end by itself.
	Until time.Time
}

type machines struct {
	keys map[string]*machineKey
	used []string
}

type machineKey struct {
	Machine
	secrets []secret
}

type secret struct {
	hash  [sha256.Size]byte
	until time.Time
}

func newMachines() machines { return machines{keys: map[string]*machineKey{}} }

func write(sort token.Sort, id string) string {
	var secret [32]byte
	_, _ = rand.Read(secret[:]) // never fails
	return token.Write(sort, id, secret)
}

func until(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.Unix()
}

// wire is how the bundle says it.
func (m machines) wire() map[string]any {
	keys := map[string]any{}
	for id, k := range m.keys {
		secrets := []any{}
		for _, s := range k.secrets {
			one := map[string]any{"hash": hex.EncodeToString(s.hash[:])}
			if end := until(s.until); end != nil {
				one["until"] = end
			}
			secrets = append(secrets, one)
		}
		key := map[string]any{
			"sub": k.Sub, "name": k.Name, "agent": k.Agent, "actions": append([]string{}, k.Actions...), "secrets": secrets,
		}
		if end := until(k.Until); end != nil {
			key["until"] = end
		}
		keys[id] = key
	}
	return keys
}

func (p *Provider) makes(f func(m *machines)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f(&p.machines)
	p.given.version++
	p.given.ring()
}

func (p *Provider) makeKey(sort token.Sort, m Machine) string {
	id := make([]byte, 16)
	_, _ = rand.Read(id) // never fails
	text := write(sort, hex.EncodeToString(id))
	p.makes(func(all *machines) {
		all.keys[hex.EncodeToString(id)] = &machineKey{m, []secret{{hash: sha256.Sum256([]byte(text))}}}
	})
	return text
}

// MakeKey makes a key for this program, as its owner does it at idp, and shows it
// once.
func (p *Provider) MakeKey(m Machine) string { return p.makeKey(token.Key, m) }

// Connect is an app that connects itself, and somebody says yes to it at idp. It
// gets a token for the program, and one that is good at idp alone.
func (p *Provider) Connect(m Machine) (access, refresh string) {
	access = p.makeKey(token.Access, m)
	return access, write(token.Refresh, id(access))
}

// id is the one in the text of a key.
func id(text string) string {
	_, id, ok := token.Read(text)
	if !ok {
		panic("this is no key")
	}
	return id
}

// NewSecret gives the key another text. The one before is good for so long.
func (p *Provider) NewSecret(text string, keep time.Duration) string {
	fresh := write(token.Sort(text[:4]), id(text))
	p.makes(func(all *machines) {
		key := all.keys[id(text)]
		key.secrets = []secret{{hash: sha256.Sum256([]byte(fresh))}}
		if keep > 0 {
			key.secrets = append(key.secrets, secret{sha256.Sum256([]byte(text)), time.Now().Add(keep)})
		}
	})
	return fresh
}

// EndKey ends it, at once.
func (p *Provider) EndKey(text string) {
	p.makes(func(all *machines) { delete(all.keys, id(text)) })
}

// Used are the ids of the keys that a program said were used, in the order in
// which it did, each time.
func (p *Provider) Used() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.machines.used)
}

// aboutAgents is what an app reads that found the way here from a 401 of the
// program. What comes after it is between the app and idp: [Provider.Connect].
func (p *Provider) aboutAgents(w http.ResponseWriter, _ *http.Request) {
	issuer := p.issuer + "/agents"
	say(w, http.StatusOK, map[string]any{
		"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token",
		"revocation_endpoint": issuer + "/revoke", "code_challenge_methods_supported": []string{"S256"},
		"client_id_metadata_document_supported": true, "token_endpoint_auth_methods_supported": []string{"none"},
		"grant_types_supported": []string{"authorization_code", "refresh_token"}, "scopes_supported": []string{"read", "change"},
		"authorization_response_iss_parameter_supported": true,
	})
}

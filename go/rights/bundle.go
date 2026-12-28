package rights

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
)

// Bundle holds the rights in one program, with where they stand in time.
type Bundle struct {
	// Program is its name at idp.
	Program string
	// At is which life of idp this is, and which state within it.
	At At
	// Manifest is the version of the program's manifest that counts.
	Manifest int64
	// Help names who can help somebody who lacks a right.
	Help []string
	// Format is how it was written. 1 is that of an idp that knows no keys yet, 2
	// that of one that says nothing about programs.
	Format int64
	// Issued holds the keys of agents and scripts for this program, by their id.
	Issued map[string]Issued
	// Programs are the others that may ask here for themselves.
	Programs Programs
	Rights
}

// Programs are other programs, as idp describes them to this one.
type Programs struct {
	// Audience is how this program is called in what the others sign. Empty: idp
	// does not know yet that programs can ask.
	Audience string
	// All of them, by their ids.
	All map[string]*Known
}

// Known is another program.
type Known struct {
	// Name is what it is called.
	Name string
	// Given is what it was given here, by name.
	Given []Grant
	// Keys are the public halves of its own: EC on P-256.
	Keys []*ecdsa.PublicKey
}

// Issued is a key that idp gave to an agent or a script of somebody.
type Issued struct {
	// Sub is whose it is.
	Sub string
	// Name is what they call it.
	Name string
	// Agent: an AI works with it, not a script.
	Agent bool
	// Until it is good, in seconds since 1970; nil: it does not end by itself.
	Until *int64
	// Actions are all that it was made for.
	Actions []string
	// Secrets are those that are good for it: two while one takes the place of the
	// other.
	Secrets []IssuedSecret
}

// IssuedSecret is what a secret is known by.
type IssuedSecret struct {
	// Hash is the SHA-256 of the whole text.
	Hash [32]byte
	// Until it is good; nil: as long as the key.
	Until *int64
}

// At is a point in the life of the rights. It only goes up.
type At struct{ Epoch, Version int64 }

// Before says whether a is older than b.
func (a At) Before(b At) bool {
	return a.Epoch < b.Epoch || a.Epoch == b.Epoch && a.Version < b.Version
}

func (a At) String() string { return fmt.Sprintf("%d.%d", a.Epoch, a.Version) }

type wire struct {
	Format   int64  `json:"format"`
	Program  string `json:"program"`
	Epoch    *int64 `json:"epoch"`
	Version  *int64 `json:"version"`
	Manifest *int64 `json:"manifest"`
	Fresh    *struct {
		Manage *int64 `json:"manage"`
		Other  *int64 `json:"other"`
	} `json:"fresh"`
	Help    []string `json:"help"`
	Actions map[string]struct {
		Level      string   `json:"level"`
		On         []string `json:"on"`
		Proof      string   `json:"proof"`
		PersonOnly bool     `json:"person_only"`
	} `json:"actions"`
	Things   map[string][]string    `json:"things"`
	Roles    map[string][]string    `json:"roles"`
	Everyone []string               `json:"everyone"`
	People   map[string][]wireGrant `json:"people"`
	Rules    []wireRule             `json:"rules"`
	Audience *string                `json:"audience"`
	Programs map[string]struct {
		Name  *string      `json:"name"`
		Keys  *[]wireKey   `json:"keys"`
		Roles *[]wireGrant `json:"roles"`
	} `json:"programs"`
	Keys map[string]struct {
		Sub     string    `json:"sub"`
		Name    *string   `json:"name"`
		Agent   *bool     `json:"agent"`
		Until   *int64    `json:"until"`
		Actions *[]string `json:"actions"`
		Secrets *[]struct {
			Hash  string `json:"hash"`
			Until *int64 `json:"until"`
		} `json:"secrets"`
	} `json:"keys"`
}

type wireGrant struct {
	ID    string `json:"id"`
	Role  string `json:"role"`
	Until *int64 `json:"until"`
	On    *Thing `json:"on"`
}

func grants(all []wireGrant) []Grant {
	given := make([]Grant, len(all))
	for i, g := range all {
		given[i] = Grant(g)
	}
	return given
}

// wireKey is the public half of a program's own key.
type wireKey struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (k wireKey) read() (*ecdsa.PublicKey, error) {
	wrong := errors.New("a public key is not one on P-256")
	point := []byte{4}
	for _, text := range []string{k.X, k.Y} {
		number, err := base64.RawURLEncoding.Strict().DecodeString(text)
		if err != nil || len(number) != 32 || len(text) != 43 {
			return nil, wrong
		}
		point = append(point, number...)
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil || k.Crv != "P-256" || k.Kty != "EC" {
		return nil, wrong
	}
	return key, nil
}

type wireRule struct {
	ID   string          `json:"id"`
	Who  json.RawMessage `json:"who"`
	What struct {
		Everything *bool     `json:"everything"`
		Level      *string   `json:"level"`
		Actions    *[]string `json:"actions"`
	} `json:"what"`
	Unless *[]struct {
		Network        *[]string `json:"network"`
		SignedInWith   *string   `json:"signed_in_with"`
		SignedInWithin *int64    `json:"signed_in_within"`
	} `json:"unless"`
}

var (
	levels  = map[string]Level{"read": LevelRead, "change": LevelChange, "manage": LevelManage}
	proofs  = map[string]Need{"": Nothing, "again": Again, "second_factor": WithSecondFactor}
	factors = map[string]Factor{"second_factor": SecondFactor, "passkey": Passkey}
)

// strict reads JSON and refuses what it does not know, and what comes after it.
func strict(raw []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("something comes after the end")
	}
	return nil
}

// Read reads what idp sent. Everything that this kit does not know is an error:
// it must not guess what a new kind of rule would have taken away.
func Read(raw []byte) (*Bundle, error) {
	var w wire
	if err := strict(raw, &w); err != nil {
		return nil, err
	}
	if w.Format < 1 || w.Format > 3 {
		return nil, fmt.Errorf("format %d is not known", w.Format)
	}
	if w.Program == "" || w.Epoch == nil || w.Version == nil || w.Manifest == nil || w.Fresh == nil ||
		w.Fresh.Manage == nil || w.Fresh.Other == nil || w.Actions == nil || w.Roles == nil || w.People == nil {
		return nil, errors.New("something is missing")
	}
	if (w.Format >= 2) != (w.Keys != nil) {
		return nil, errors.New("keys belong to format 2")
	}
	if third := w.Format == 3; third != (w.Programs != nil) || third != (w.Audience != nil) {
		return nil, errors.New("programs and audience belong to format 3")
	}
	b := &Bundle{
		Program: w.Program, At: At{*w.Epoch, *w.Version}, Manifest: *w.Manifest, Help: w.Help,
		Format: w.Format, Issued: map[string]Issued{}, Programs: Programs{All: map[string]*Known{}},
		Rights: Rights{
			FreshManage: *w.Fresh.Manage, FreshOther: *w.Fresh.Other,
			Actions: map[string]Action{}, Things: w.Things, Roles: map[string]map[string]bool{},
			Everyone: w.Everyone, People: map[string][]Grant{},
		},
	}
	for name, a := range w.Actions {
		level, known := levels[a.Level]
		proof, knownProof := proofs[a.Proof]
		if !known || !knownProof {
			return nil, fmt.Errorf("action %s: level %q or proof %q is not known", name, a.Level, a.Proof)
		}
		b.Actions[name] = Action{Level: level, On: a.On, Proof: proof, PersonOnly: a.PersonOnly}
	}
	// Sorted, so that both languages name the same one of two.
	slices.Sort(b.Everyone)
	for role, actions := range w.Roles {
		b.Roles[role] = set(actions)
	}
	for sub, given := range w.People {
		b.People[sub] = grants(given)
	}
	if w.Audience != nil {
		b.Programs.Audience = *w.Audience
	}
	for id, p := range w.Programs {
		if p.Name == nil || p.Keys == nil || p.Roles == nil {
			return nil, fmt.Errorf("program %s: something is missing", id)
		}
		known := &Known{Name: *p.Name, Given: grants(*p.Roles)}
		for _, k := range *p.Keys {
			key, err := k.read()
			if err != nil {
				return nil, fmt.Errorf("program %s: %w", id, err)
			}
			known.Keys = append(known.Keys, key)
		}
		b.Programs.All[id] = known
	}
	for _, r := range w.Rules {
		rule, err := r.read()
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		b.Rules = append(b.Rules, rule)
	}
	for id, k := range w.Keys {
		if k.Sub == "" || k.Name == nil || k.Agent == nil || k.Actions == nil || k.Secrets == nil {
			return nil, fmt.Errorf("key %s: something is missing", id)
		}
		issued := Issued{Sub: k.Sub, Name: *k.Name, Agent: *k.Agent, Until: k.Until, Actions: *k.Actions}
		for _, s := range *k.Secrets {
			hash, err := hex.DecodeString(s.Hash)
			if err != nil || len(hash) != 32 {
				return nil, fmt.Errorf("key %s: a hash is none", id)
			}
			issued.Secrets = append(issued.Secrets, IssuedSecret{Hash: [32]byte(hash), Until: s.Until})
		}
		b.Issued[id] = issued
	}
	return b, nil
}

func (r wireRule) read() (Rule, error) {
	rule := Rule{ID: r.ID}
	var name string
	if json.Unmarshal(r.Who, &name) == nil {
		rule.Everybody, rule.Keys = name == "everybody", name == "keys"
		if !rule.Everybody && !rule.Keys {
			return rule, fmt.Errorf("who %q is not known", name)
		}
	} else {
		var who struct {
			People *[]string `json:"people"`
		}
		if err := strict(r.Who, &who); err != nil || who.People == nil {
			return rule, errors.New("who is not known")
		}
		rule.People = set(*who.People)
	}

	what, said := r.What, 0
	if what.Everything != nil {
		said++
		rule.Everything = *what.Everything
		if !rule.Everything {
			return rule, errors.New("everything: false says nothing")
		}
	}
	if what.Level != nil {
		said++
		if rule.From = levels[*what.Level]; rule.From == 0 {
			return rule, fmt.Errorf("level %q is not known", *what.Level)
		}
	}
	if what.Actions != nil {
		said++
		rule.Actions = set(*what.Actions)
	}
	if said != 1 || r.Unless == nil {
		return rule, errors.New("what or unless is not said, or said twice")
	}

	for _, u := range *r.Unless {
		c, said := Condition{Within: u.SignedInWithin}, 0
		if u.SignedInWithin != nil {
			said++
		}
		if u.SignedInWith != nil {
			said++
			if c.With = factors[*u.SignedInWith]; c.With == Unknown {
				return rule, fmt.Errorf("factor %q is not known", *u.SignedInWith)
			}
		}
		if u.Network != nil {
			said++
			for _, text := range *u.Network {
				p, err := netip.ParsePrefix(text)
				// An IPv4 address in the clothes of IPv6 has two lengths to choose
				// from, and one of them is a mistake that lets in the whole world.
				if err != nil || p.Addr().Is4In6() {
					return rule, fmt.Errorf("%s is no range of addresses", strings.ToValidUTF8(text, "?"))
				}
				c.Networks = append(c.Networks, p)
			}
		}
		if said != 1 {
			return rule, errors.New("a condition is not known, or two in one")
		}
		rule.Unless = append(rule.Unless, c)
	}
	return rule, nil
}

func set(names []string) map[string]bool {
	s := make(map[string]bool, len(names))
	for _, n := range names {
		s[n] = true
	}
	return s
}

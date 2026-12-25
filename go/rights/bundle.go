package rights

import (
	"bytes"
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
	Rights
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
	Things   map[string][]string `json:"things"`
	Roles    map[string][]string `json:"roles"`
	Everyone []string            `json:"everyone"`
	People   map[string][]struct {
		ID    string `json:"id"`
		Role  string `json:"role"`
		Until *int64 `json:"until"`
		On    *Thing `json:"on"`
	} `json:"people"`
	Rules []wireRule `json:"rules"`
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
	if w.Format != 1 {
		return nil, fmt.Errorf("format %d is not known", w.Format)
	}
	if w.Program == "" || w.Epoch == nil || w.Version == nil || w.Manifest == nil || w.Fresh == nil ||
		w.Fresh.Manage == nil || w.Fresh.Other == nil || w.Actions == nil || w.Roles == nil || w.People == nil {
		return nil, errors.New("something is missing")
	}
	b := &Bundle{
		Program: w.Program, At: At{*w.Epoch, *w.Version}, Manifest: *w.Manifest, Help: w.Help,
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
	for sub, grants := range w.People {
		b.People[sub] = make([]Grant, len(grants))
		for i, g := range grants {
			b.People[sub][i] = Grant(g)
		}
	}
	for _, r := range w.Rules {
		rule, err := r.read()
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		b.Rules = append(b.Rules, rule)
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

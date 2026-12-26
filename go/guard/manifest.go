package guard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"code.jeanavril.com/jean/idp-kit/go/rights"
)

// Manifest is what the program says can be done in it: its actions, and the
// roles it brings.
type Manifest struct {
	// text is as the program wrote it.
	text   string
	titles map[string]string
	roles  map[string]Role
	rights rights.Rights
}

// Role is one that the program brings, for a list to choose from.
type Role struct {
	// Name in the manifest.
	Name string `json:"name"`
	// Title is what people call it.
	Title string `json:"title"`
	// Help says more about it, or is empty.
	Help string `json:"help"`
}

type wire struct {
	Manifest *int64                 `json:"manifest"`
	Software *string                `json:"software"`
	Version  *int64                 `json:"version"`
	Title    *string                `json:"title"`
	Actions  map[string]*wireAction `json:"actions"`
	Roles    map[string]*wireRole   `json:"roles"`
	Things   map[string]*wireThing  `json:"things"`
	Renamed  map[string]string      `json:"renamed"`
}

type wireAction struct {
	Title      *string  `json:"title"`
	Help       string   `json:"help"`
	Level      string   `json:"level"`
	Proof      *string  `json:"proof"`
	PersonOnly *bool    `json:"person_only"`
	On         []string `json:"on"`
}

type wireRole struct {
	Title    *string   `json:"title"`
	Help     string    `json:"help"`
	Includes []string  `json:"includes"`
	Actions  *[]string `json:"actions"`
	Everyone *bool     `json:"everyone"`
}

type wireThing struct {
	Title *string  `json:"title"`
	In    []string `json:"in"`
}

var (
	levels = map[string]rights.Level{"read": rights.LevelRead, "change": rights.LevelChange, "manage": rights.LevelManage}
	proofs = map[string]rights.Need{"again": rights.Again, "second_factor": rights.WithSecondFactor}
)

// ReadManifest reads one, in JSON. idp looks at it more closely; here it is
// enough that it can be decided by. The error names all mistakes, each with its
// place, as idp names them.
func ReadManifest(raw []byte) (*Manifest, error) {
	var w wire
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&w); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("manifest: something comes after the end")
	}
	if err := w.complete(); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if mistakes := w.mistakes(); len(mistakes) > 0 {
		return nil, errors.New("manifest: " + strings.Join(mistakes, "; "))
	}
	m := &Manifest{text: string(raw), titles: map[string]string{}, roles: map[string]Role{}, rights: rights.Rights{
		FreshManage: 15 * 60, FreshOther: 24 * 60 * 60,
		Actions: map[string]rights.Action{}, Things: map[string][]string{}, Roles: map[string]map[string]bool{},
		People: map[string][]rights.Grant{},
	}}
	for name, a := range w.Actions {
		m.titles[name] = *a.Title
		action := rights.Action{Level: levels[a.Level], On: a.On, PersonOnly: a.PersonOnly != nil}
		if a.Proof != nil {
			action.Proof = proofs[*a.Proof]
		}
		m.rights.Actions[name] = action
	}
	for name, t := range w.Things {
		m.rights.Things[name] = t.In
	}
	for name, r := range w.Roles {
		m.roles[name] = Role{Name: name, Title: *r.Title, Help: r.Help}
		m.rights.Roles[name], _ = w.content(name)
		if r.Everyone != nil {
			m.rights.Everyone = append(m.rights.Everyone, name)
		}
	}
	slices.Sort(m.rights.Everyone)
	return m, nil
}

// Title is what people call an action, or empty.
func (m *Manifest) Title(action string) string { return m.titles[action] }

// Role is one that it brings.
func (m *Manifest) Role(name string) (Role, bool) {
	role, known := m.roles[name]
	return role, known
}

// Rights is what it says, with nobody in it: the actions, and the roles with
// what they include. Not to be changed.
func (m *Manifest) Rights() *rights.Rights { return &m.rights }

// IsAskedFor is for a test of the program: these are the actions that its code
// asks for, and there are no others in the manifest. The error says what is only
// on one side.
func (m *Manifest) IsAskedFor(actions ...string) error {
	var all []string
	asked := map[string]bool{}
	for _, a := range slices.Sorted(slices.Values(actions)) {
		if _, known := m.titles[a]; !known && !asked[a] {
			all = append(all, a+" is asked for and not in the manifest")
		}
		asked[a] = true
	}
	for _, a := range sorted(m.titles) {
		if !asked[a] {
			all = append(all, a+" is in the manifest and nobody asks for it")
		}
	}
	if len(all) > 0 {
		return errors.New(strings.Join(all, "; "))
	}
	return nil
}

func sorted[T any](m map[string]T) []string { return slices.Sorted(maps.Keys(m)) }

// complete: everything that has to be there is, and has a value that is known.
func (w *wire) complete() error {
	if w.Manifest == nil || w.Software == nil || w.Version == nil || w.Title == nil || w.Actions == nil || w.Roles == nil {
		return errors.New("something is missing")
	}
	for _, name := range sorted(w.Actions) {
		a := w.Actions[name]
		switch {
		case a == nil || a.Title == nil:
			return fmt.Errorf("/actions/%s: something is missing", name)
		case levels[a.Level] == 0:
			return fmt.Errorf("/actions/%s: level %q is not known", name, a.Level)
		case a.Proof != nil && proofs[*a.Proof] == rights.Nothing:
			return fmt.Errorf("/actions/%s: proof %q is not known", name, *a.Proof)
		}
	}
	for _, name := range sorted(w.Roles) {
		if r := w.Roles[name]; r == nil || r.Title == nil || r.Actions == nil {
			return fmt.Errorf("/roles/%s: something is missing", name)
		}
	}
	for _, name := range sorted(w.Things) {
		if t := w.Things[name]; t == nil || t.Title == nil {
			return fmt.Errorf("/things/%s: something is missing", name)
		}
	}
	return nil
}

func (w *wire) mistakes() []string {
	var all []string
	wrong := func(says, at string, more ...any) { all = append(all, fmt.Sprintf(at, more...)+": "+says) }
	const onlyTrue = "must be true, or left out"
	if *w.Manifest != 1 {
		wrong("this kit reads format 1 only", "/manifest")
	}
	if *w.Software == "" {
		wrong("is empty", "/software")
	}
	if *w.Version < 1 {
		wrong("must be a whole number from 1 on", "/version")
	}
	if *w.Title == "" {
		wrong("is empty", "/title")
	}
	for _, name := range sorted(w.Actions) {
		a := w.Actions[name]
		if *a.Title == "" {
			wrong("is empty", "/actions/%s/title", name)
		}
		if a.PersonOnly != nil && !*a.PersonOnly {
			wrong(onlyTrue, "/actions/%s/person_only", name)
		}
		for i, kind := range a.On {
			if w.Things[kind] == nil {
				wrong("there is no thing "+kind, "/actions/%s/on/%d", name, i)
			}
		}
	}
	for _, name := range sorted(w.Roles) {
		r := w.Roles[name]
		if *r.Title == "" {
			wrong("is empty", "/roles/%s/title", name)
		}
		for i, other := range r.Includes {
			if w.Roles[other] == nil {
				wrong("there is no role "+other, "/roles/%s/includes/%d", name, i)
			}
		}
		for i, action := range *r.Actions {
			if w.Actions[action] == nil {
				wrong("there is no action "+action, "/roles/%s/actions/%d", name, i)
			}
		}
		content, circle := w.content(name)
		if circle {
			wrong("includes itself in the end", "/roles/%s/includes", name)
		}
		if r.Everyone != nil && !*r.Everyone {
			wrong(onlyTrue, "/roles/%s/everyone", name)
		}
		if r.Everyone != nil && *r.Everyone {
			for _, action := range sorted(content) {
				a := w.Actions[action]
				if a != nil && (a.Level == "manage" || a.Proof != nil || a.PersonOnly != nil && *a.PersonOnly) {
					wrong(action+" is too much for everyone who may use the program", "/roles/%s/everyone", name)
				}
			}
		}
	}
	above := func(name string) []string {
		if t := w.Things[name]; t != nil {
			return t.In
		}
		return nil
	}
	for _, name := range sorted(w.Things) {
		t := w.Things[name]
		if *t.Title == "" {
			wrong("is empty", "/things/%s/title", name)
		}
		for i, other := range t.In {
			if w.Things[other] == nil {
				wrong("there is no thing "+other, "/things/%s/in/%d", name, i)
			}
		}
		if _, circle := reached(name, above); circle {
			wrong("lies in itself in the end", "/things/%s/in", name)
		}
	}
	for _, old := range sorted(w.Renamed) {
		if w.Actions[old] != nil {
			wrong("this action still exists", "/renamed/%s", old)
		}
		if now := w.Renamed[old]; w.Actions[now] == nil {
			wrong("there is no action "+now, "/renamed/%s", old)
		}
	}
	return all
}

// content is what a role contains, and whether it includes itself in the end.
func (w *wire) content(role string) (map[string]bool, bool) {
	roles, circle := reached(role, func(name string) []string {
		if r := w.Roles[name]; r != nil {
			return r.Includes
		}
		return nil
	})
	actions := map[string]bool{}
	for name := range roles {
		if r := w.Roles[name]; r != nil {
			for _, a := range *r.Actions {
				actions[a] = true
			}
		}
	}
	return actions, circle
}

// reached is everything that is reached from a name, with it, and whether it is
// reached again itself.
func reached(from string, next func(string) []string) (seen map[string]bool, circle bool) {
	seen = map[string]bool{from: true}
	for open := []string{from}; len(open) > 0; {
		name := open[len(open)-1]
		open = open[:len(open)-1]
		for _, other := range next(name) {
			circle = circle || other == from
			if !seen[other] {
				seen[other] = true
				open = append(open, other)
			}
		}
	}
	return seen, circle
}

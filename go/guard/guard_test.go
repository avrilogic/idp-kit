package guard_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	idpkit "code.jeanavril.com/jean/idp-kit/go"
	"code.jeanavril.com/jean/idp-kit/go/guard"
	"code.jeanavril.com/jean/idp-kit/go/oidctest"
	"code.jeanavril.com/jean/idp-kit/go/rights"
)

// The cases of cases/guard.json, which the Rust crate passes as well, and what a
// guard does over time.

type file struct {
	About     string         `json:"about"`
	Manifest  map[string]any `json:"manifest"`
	Manifests []struct {
		Says  string  `json:"says"`
		At    string  `json:"at"`
		To    any     `json:"to"`
		Wrong *string `json:"wrong"`
	} `json:"manifests"`
	Bundle    map[string]any `json:"bundle"`
	KeysAbout string         `json:"keys_about"`
	Keys      map[string]struct {
		Sub     string   `json:"sub"`
		Name    string   `json:"name"`
		Agent   bool     `json:"agent"`
		Until   int64    `json:"until,omitempty"`
		Actions []string `json:"actions"`
		Secrets []struct {
			Hash  string `json:"hash"`
			Until int64  `json:"until,omitempty"`
		} `json:"secrets"`
	} `json:"keys"`
	MachinesAbout string `json:"machines_about"`
	Machines      []struct {
		Says          string            `json:"says"`
		Mode          string            `json:"mode"`
		Authorization string            `json:"authorization"`
		Heard         int64             `json:"heard"`
		Switches      oidctest.Switches `json:"switches"`
		Asks          bool              `json:"asks"`
		Key           string            `json:"key"`
		By            string            `json:"by"`
		Status        int               `json:"status"`
		Reason        string            `json:"reason"`
	} `json:"machines"`
	Resources []struct {
		Says     string         `json:"says"`
		Resource string         `json:"resource"`
		Issuer   string         `json:"issuer"`
		Path     string         `json:"path"`
		JSON     map[string]any `json:"json"`
		Nothing  string         `json:"nothing"`
		Refused  string         `json:"refused"`
		Wrong    string         `json:"wrong"`
	} `json:"resources"`
	Questions       []question `json:"questions"`
	AnswersAbout    string     `json:"answers_about"`
	Answers         []answer   `json:"answers"`
	ManifestAnswers []struct {
		answer
		Again bool `json:"again"`
	} `json:"manifest_answers"`
}

type answer struct {
	Says     string            `json:"says"`
	Switches oidctest.Switches `json:"switches"`
	Log      string            `json:"log"`
	Taken    bool              `json:"taken"`
}

type question struct {
	Says    string         `json:"says"`
	Mode    string         `json:"mode"`
	ID      string         `json:"id"`
	Sub     string         `json:"sub"`
	Roles   []string       `json:"roles"`
	Also    []string       `json:"also"`
	Machine string         `json:"machine"`
	Key     any            `json:"key"`
	Chosen  string         `json:"chosen"`
	Choices []string       `json:"choices"`
	Action  string         `json:"action"`
	Thing   []string       `json:"thing"`
	Now     circumstances  `json:"now"`
	Heard   int64          `json:"heard"`
	Log     string         `json:"log"`
	Person  string         `json:"person"`
	JSON    map[string]any `json:"json"`
	// Challenge is the header of the 403 to a machine.
	Challenge string `json:"challenge"`
	Logs      string `json:"logs"`
}

type circumstances struct {
	From     netip.Addr `json:"from"`
	SignedIn *int64     `json:"signed_in"`
	With     string     `json:"with"`
}

func (c circumstances) read() rights.Now {
	factors := map[string]rights.Factor{
		"": rights.Unknown, "password": rights.Password, "second_factor": rights.SecondFactor, "passkey": rights.Passkey,
	}
	return rights.Now{From: c.From, SignedIn: c.SignedIn, With: factors[c.With]}
}

func things(all []string) (things []rights.Thing) {
	for _, text := range all {
		kind, id, _ := strings.Cut(text, ":")
		things = append(things, rights.Thing{Kind: kind, ID: id})
	}
	return things
}

func cases(t *testing.T) (f file, manifest []byte) {
	t.Helper()
	raw, err := os.ReadFile("../../cases/guard.json")
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		t.Fatal(err)
	}
	if len(f.Manifests) == 0 || len(f.Machines) == 0 || len(f.Resources) == 0 || len(f.Questions) == 0 || len(f.Answers) == 0 || len(f.ManifestAnswers) == 0 {
		t.Fatal("no cases")
	}
	return f, text(t, f.Manifest)
}

// withKeys is the bundle in format 2.
func (f file) withKeys() map[string]any {
	all := maps.Clone(f.Bundle)
	all["format"], all["keys"] = 2, f.Keys
	return all
}

func (f file) machine(id string) *guard.Machine {
	k := f.Keys[id]
	return &guard.Machine{ID: id, Sub: k.Sub, Name: k.Name, Agent: k.Agent, Actions: k.Actions}
}

func text(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// lines keeps what is logged.
type lines struct {
	mu  sync.Mutex
	all []string
}

func (l *lines) Enabled(context.Context, slog.Level) bool { return true }
func (l *lines) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *lines) WithGroup(string) slog.Handler            { return l }
func (l *lines) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.all = append(l.all, r.Message)
	return nil
}

func (l *lines) with(start string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var some []string
	for _, line := range l.all {
		if strings.HasPrefix(line, start) {
			some = append(some, line)
		}
	}
	return some
}

func (l *lines) waitFor(t *testing.T, start string) {
	t.Helper()
	until(t, func() string { return fmt.Sprintf("%q is not in %q", start, l.with("")) }, func() bool { return l.with(start) != nil })
}

func until(t *testing.T, what func() string, met func() bool) {
	t.Helper()
	for start := time.Now(); !met(); time.Sleep(5 * time.Millisecond) {
		if time.Since(start) > 20*time.Second {
			t.Fatal(what())
		}
	}
}

// row is a store in memory.
type row struct {
	mu     sync.Mutex
	saved  []byte
	broken bool
}

func rowOf(t *testing.T, heard int64, bundle any) *row {
	return &row{saved: text(t, map[string]any{"heard": time.Now().Unix() - heard, "bundle": bundle})}
}

func (r *row) Load(context.Context) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.broken {
		return nil, errors.New("no room")
	}
	return r.saved, nil
}

func (r *row) Save(_ context.Context, text []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.broken {
		return errors.New("no room")
	}
	r.saved = text
	return nil
}

func (r *row) breaks(broken bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.broken = broken
}

func (r *row) text() string {
	saved, _ := r.Load(context.Background())
	return string(saved)
}

func start(t *testing.T, manifest []byte, there *oidctest.Provider, mode guard.Mode, r *row) (*guard.Guard, *lines) {
	t.Helper()
	l := &lines{}
	g, err := guard.Start(t.Context(), manifest, there.Guard(mode, slog.New(l)), r)
	if err != nil {
		t.Fatal(err)
	}
	return g, l
}

func idp(t *testing.T) *oidctest.Provider {
	there := oidctest.New()
	t.Cleanup(there.Close)
	return there
}

// writes: may they write pages, by what idp gave?
func writes(g *guard.Guard, sub string) bool {
	return g.Check(guard.Account{ID: sub, Sub: sub}, "page.edit", []rights.Thing{{Kind: "notebook", ID: "42"}}, rights.Now{}).Yes()
}

func TestManifests(t *testing.T) {
	first, _ := cases(t)
	for i := range first.Manifests {
		f, _ := cases(t) // each changes one of its own
		c := f.Manifests[i]
		path := strings.Split(c.At[1:], "/")
		parent := f.Manifest
		for _, name := range path[:len(path)-1] {
			parent = parent[name].(map[string]any)
		}
		name := path[len(path)-1]
		if c.To == nil {
			delete(parent, name)
		} else {
			parent[name] = c.To
		}
		_, err := guard.ReadManifest(text(t, f.Manifest))
		switch {
		case (err == nil) != (c.Wrong == nil):
			t.Errorf("%s: %v", c.Says, err)
		case err != nil && *c.Wrong != "" && err.Error() != *c.Wrong:
			t.Errorf("%s: %v, want %s", c.Says, err, *c.Wrong)
		}
	}
}

func TestIsAskedFor(t *testing.T) {
	_, manifest := cases(t)
	m, err := guard.ReadManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	all := []string{"notebook.read", "page.edit", "notebook.delete", "everything.export", "people.manage"}
	if err := m.IsAskedFor(all...); err != nil {
		t.Error(err)
	}
	err = m.IsAskedFor(append(all[1:], "page.print")...)
	want := "page.print is asked for and not in the manifest; notebook.read is in the manifest and nobody asks for it"
	if err == nil || err.Error() != want {
		t.Error(err)
	}
}

func TestQuestions(t *testing.T) {
	f, manifest := cases(t)
	there := idp(t)
	there.Set(oidctest.Switches{Silent: true})
	for _, q := range f.Questions {
		t.Run(q.Says, func(t *testing.T) {
			mode, err := guard.ParseMode(q.Mode)
			if err != nil {
				t.Fatal(err)
			}
			g, l := start(t, manifest, there, mode, rowOf(t, q.Heard, f.Bundle))
			who := guard.Account{ID: "7", Sub: q.Sub, Roles: q.Roles, Also: q.Also, Chosen: q.Chosen}
			if q.ID != "" {
				who.ID = q.ID
			}
			if q.Machine != "" {
				who.Machine = f.machine(q.Machine)
			}
			switch key := q.Key.(type) {
			case string:
				who.Key = &rights.Key{All: key == "all"}
			case []any:
				who.Key = &rights.Key{}
				for _, action := range key {
					who.Key.Actions = append(who.Key.Actions, action.(string))
				}
			}
			if q.Choices != nil {
				names := []string{}
				for _, role := range g.Roles(who) {
					names = append(names, role.Name)
					if role.Title == "" {
						t.Errorf("%s has no title", role.Name)
					}
				}
				if !slices.Equal(names, q.Choices) {
					t.Errorf("choices %q, want %q", names, q.Choices)
				}
			}
			thing, now := things(q.Thing), q.Now.read()
			// Twice, and it is logged once.
			g.Check(who, q.Action, thing, now)
			d := g.Check(who, q.Action, thing, now)
			if d.ForLog() != q.Log {
				t.Errorf("%s, want %s", d.ForLog(), q.Log)
			}
			said := ""
			if refusal := d.ForPerson(); refusal != nil {
				said = refusal.String()
			}
			if said != q.Person || d.Yes() != (q.Person == "") {
				t.Errorf("%s, want %s", said, q.Person)
			}
			var got map[string]any
			if err := json.Unmarshal(text(t, d.ForPerson()), &got); err != nil || q.JSON != nil && !reflect.DeepEqual(got, q.JSON) {
				t.Errorf("%v, want %v", got, q.JSON)
			}
			if got := d.Challenge(nil); got != q.Challenge {
				t.Errorf("%s, want %s", got, q.Challenge)
			}
			var want []string
			if q.Logs != "" {
				want = []string{q.Logs}
			}
			if got := l.with(""); !slices.Equal(got, want) {
				t.Errorf("logs %q, want %q", got, want)
			}
		})
	}
}

// Bob is an editor. Then something goes wrong, and Bob is let in no more.
func TestAnswers(t *testing.T) {
	f, manifest := cases(t)
	for _, c := range f.Answers {
		t.Run(c.Says, func(t *testing.T) {
			t.Parallel()
			there, r := idp(t), &row{}
			there.Give("bob", "editor")
			g, l := start(t, manifest, there, guard.Idp, r)
			l.waitFor(t, "rights 1.2 are here")
			kept := r.text()
			if !writes(g, "bob") || !strings.Contains(kept, "bob") {
				t.Fatal("Bob may not, or is not kept")
			}

			there.Set(c.Switches)
			there.Take("bob")
			l.waitFor(t, c.Log)
			if writes(g, "bob") == c.Taken || (g.Standing().Trouble == "") != c.Taken {
				t.Errorf("%+v", g.Standing())
			}
			// Nothing counts as fresh, and what was kept is still there.
			if (r.text() == kept) == c.Taken {
				t.Error(r.text())
			}

			if !c.Taken {
				there.Set(oidctest.Switches{})
				l.waitFor(t, "rights 1.3 are here")
				l.waitFor(t, "idp answers about rights")
				if writes(g, "bob") || g.Standing().Trouble != "" {
					t.Errorf("%+v", g.Standing())
				}
			}
		})
	}
}

func TestAnswersToTheManifest(t *testing.T) {
	f, manifest := cases(t)
	for _, c := range f.ManifestAnswers {
		t.Run(c.Says, func(t *testing.T) {
			t.Parallel()
			there := idp(t)
			there.Set(c.Switches)
			_, l := start(t, manifest, there, guard.Compare, &row{})
			l.waitFor(t, "manifest: ")
			if got := l.with("manifest: "); !slices.Equal(got, []string{c.Log}) {
				t.Errorf("%q, want %q", got, c.Log)
			}
			until(t, func() string { return "it is not asked again" }, func() bool { return there.Asked("/permissions/bundle") > 1 })
			if c.Again {
				there.Set(oidctest.Switches{})
				l.waitFor(t, "manifest: version 12 counts")
			} else if n := there.Asked("/permissions/manifest"); n != 1 {
				t.Errorf("sent %d times", n)
			}
		})
	}
}

func TestWhatItTellsIdp(t *testing.T) {
	f, manifest := cases(t)
	there, l := idp(t), &lines{}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	g, err := guard.Start(ctx, manifest, there.Guard(guard.Compare, slog.New(l)), &row{})
	if err != nil {
		t.Fatal(err)
	}
	l.waitFor(t, "rights 1.1 are here")
	var sent map[string]any
	if err := json.Unmarshal([]byte(there.Said("/permissions/manifest").Get("manifest")), &sent); err != nil || !reflect.DeepEqual(sent, f.Manifest) {
		t.Errorf("%v %v", sent, err)
	}
	has := func(at string) {
		t.Helper()
		asked := func() string { return there.Said("/permissions/bundle").Encode() }
		until(t, asked, func() bool {
			version, more, _ := strings.Cut(at, "&")
			return asked() == strings.TrimSuffix("have="+version+"&mode=compare&reads=2&wait=25&"+more, "&")
		})
	}
	has("1.1")
	// Only what it does: an address was never passed.
	bob := guard.Account{Sub: "bob"}
	g.Check(bob, "page.edit", nil, rights.Now{})
	has("1.1")
	g.Check(bob, "page.edit", nil, idpkit.SignedIn{}.Now(netip.MustParseAddr("192.0.2.7")))

	// It is told while it waits, and not at the next question.
	began := time.Now()
	there.Give("bob", "editor")
	l.waitFor(t, "rights 1.2 are here")
	if took := time.Since(began); took > time.Second {
		t.Error(took)
	}

	// Once it is over, nobody asks any more.
	has("1.2&where=known")
	stop()
	time.Sleep(50 * time.Millisecond)
	before := there.Asked("/permissions/bundle")
	there.Give("bob")
	time.Sleep(200 * time.Millisecond)
	if n := there.Asked("/permissions/bundle"); n != before || len(l.with("no news")) > 0 {
		t.Errorf("%d, %d before, %q", n, before, l.with(""))
	}
}

func TestARestartWithoutIdp(t *testing.T) {
	f, manifest := cases(t)
	there, r := idp(t), &row{}
	there.Give("bob", "editor")
	_, l := start(t, manifest, there, guard.Idp, r)
	l.waitFor(t, "rights 1.2 are here")

	there.Set(oidctest.Switches{Silent: true})
	again, _ := start(t, manifest, there, guard.Idp, &row{saved: []byte(r.text())})
	s := again.Standing()
	if !writes(again, "bob") || s.At == nil || s.At.String() != "1.2" || s.Heard >= 60 || again.Bundle().People["bob"] == nil {
		t.Errorf("%+v", s)
	}

	// What is no use is not used, and nothing kept is no yes.
	f.Bundle["program"] = "other"
	for _, kept := range []*row{{saved: []byte("words")}, {saved: []byte(`{"heard": 0, "bundle": {"format": 2}}`)}, rowOf(t, 0, f.Bundle)} {
		g, l := start(t, manifest, there, guard.Idp, kept)
		if len(l.with("the kept rights are no use: ")) != 1 || writes(g, "bob") || g.Standing().At != nil {
			t.Errorf("%s: %q", kept.saved, l.with(""))
		}
	}

	// A store that cannot be read may hold newer rights than idp sends.
	_, err := guard.Start(t.Context(), manifest, there.Guard(guard.Idp, nil), &row{broken: true})
	if err == nil || err.Error() != "the store: no room" {
		t.Error(err)
	}
}

func TestAStoreWithoutRoom(t *testing.T) {
	_, manifest := cases(t)
	there, r := idp(t), &row{}
	there.Give("bob", "editor")
	g, l := start(t, manifest, there, guard.Idp, r)
	l.waitFor(t, "rights 1.2 are here")
	r.breaks(true)
	there.Take("bob")
	l.waitFor(t, "no news about rights: rights cannot be kept: no room")
	if !writes(g, "bob") {
		t.Error("used and not kept")
	}
	r.breaks(false)
	l.waitFor(t, "rights 1.3 are here")
	if writes(g, "bob") {
		t.Error("not used")
	}
}

func TestSettings(t *testing.T) {
	_, manifest := cases(t)
	there := idp(t)
	good := there.Guard(guard.Idp, slog.New(&lines{}))
	if said := fmt.Sprintf("%v %+v %#v", good, good, good); strings.Contains(said, oidctest.ClientSecret) {
		t.Error(said)
	}
	for says, change := range map[string]func(*guard.Settings){
		"address":                   func(s *guard.Settings) { s.Address = "http://id.example" },
		"client id":                 func(s *guard.Settings) { s.ClientID = "" },
		"ca: no certificate in PEM": func(s *guard.Settings) { s.CA = []byte("words") },
		`rights "both"`:             func(s *guard.Settings) { s.Mode = "both" },
	} {
		s := good
		change(&s)
		if _, err := guard.Start(t.Context(), manifest, s, &row{}); err == nil || !strings.HasPrefix(err.Error(), says) {
			t.Errorf("%s: %v", says, err)
		}
	}

	// Without idp there is nobody to ask.
	g, err := guard.WithoutIdp(manifest, nil)
	if err != nil || g.Manifest().Title("page.edit") != "Write pages" {
		t.Error(err)
	}
	start(t, manifest, there, guard.Own, &row{})
	time.Sleep(100 * time.Millisecond)
	if there.Asked("/permissions/manifest") != 0 {
		t.Error("idp is told")
	}
}

// Only the CA that is named is believed.
func TestCA(t *testing.T) {
	_, manifest := cases(t)
	tls := httptest.NewTLSServer(http.NotFoundHandler())
	defer tls.Close()
	for says, ca := range map[string][]byte{
		"manifest: idp says 404": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tls.Certificate().Raw}),
		"manifest: Post":         nil,
	} {
		l := &lines{}
		s := guard.Settings{Address: tls.URL, ClientID: "a", ClientSecret: "b", CA: ca, Mode: guard.Idp, Log: slog.New(l)}
		if _, err := guard.Start(t.Context(), manifest, s, &row{}); err != nil {
			t.Fatal(err)
		}
		l.waitFor(t, says)
	}
}

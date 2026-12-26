package rights

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

// The questions of cases/, which the Rust crate answers as well.

type file struct {
	About  string          `json:"about"`
	Bundle json.RawMessage `json:"bundle"`
	Now    map[string]any  `json:"now"`
	Cases  []question      `json:"cases"`
	// Choices: of which roles somebody can choose one.
	Choices []struct {
		Says string   `json:"says"`
		Who  string   `json:"who"`
		Time *int64   `json:"time"`
		Are  []string `json:"are"`
	} `json:"choices"`
}

type question struct {
	Says   string          `json:"says"`
	Who    string          `json:"who"`
	Key    json.RawMessage `json:"key"`
	Chosen string          `json:"chosen"`
	Action string          `json:"action"`
	Thing  []string        `json:"thing"`
	Now    map[string]any  `json:"now"`
	Is     string          `json:"is"`
}

func read(t *testing.T, name string, into any) {
	t.Helper()
	raw, err := os.ReadFile("../../cases/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	if err := strict(raw, into); err != nil {
		t.Fatal(name, err)
	}
}

func (q question) asked(t *testing.T, usual map[string]any) (who Who, thing []Thing, now Now) {
	t.Helper()
	who.Sub, who.Chosen = q.Who, q.Chosen
	if q.Key != nil {
		who.Key = &Key{All: bytes.Equal(q.Key, []byte(`"all"`))}
		if !who.Key.All {
			if err := json.Unmarshal(q.Key, &who.Key.Actions); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, text := range q.Thing {
		kind, id, _ := strings.Cut(text, ":")
		thing = append(thing, Thing{kind, id})
	}
	// A null of the case takes away what is usual.
	get := func(name string) any {
		if v, said := q.Now[name]; said {
			return v
		}
		return usual[name]
	}
	now.Time, now.Heard = int64(get("time").(float64)), int64(get("heard").(float64))
	if from, known := get("from").(string); known {
		now.From = netip.MustParseAddr(from)
	}
	if ago, known := get("signed_in").(float64); known {
		s := int64(ago)
		now.SignedIn = &s
	}
	if with, known := get("with").(string); known {
		if now.With = factors[with]; with == "password" {
			now.With = Password
		}
	}
	return who, thing, now
}

func answer(t *testing.T, f file) {
	t.Helper()
	b, err := Read(f.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range f.Cases {
		who, thing, now := q.asked(t, f.Now)
		got := b.Check(who, q.Action, thing, now)
		if got.String() != q.Is {
			t.Errorf("%s: %s, want %s", q.Says, got, q.Is)
		}
		// Which and Who say what Check says.
		if got.No != Mistake {
			all, these, _ := b.Which(who, q.Action, now)
			in := func(thing Thing) bool { return slices.Contains(these, thing) }
			if (all || slices.ContainsFunc(thing, in)) != got.Yes {
				t.Errorf("%s: Which does not agree", q.Says)
			}
		}
		person := b.Check(Who{Sub: q.Who}, q.Action, thing, now)
		may := slices.Contains(b.Who(q.Action, thing, now.Time), q.Who)
		if can := person.Yes || person.Needs != Nothing; can && !may {
			t.Errorf("%s: Who does not name them", q.Says)
		}
		if (person.No == Missing || person.No == NotLetIn) && may {
			t.Errorf("%s: Who names them", q.Says)
		}
	}
}

func TestCases(t *testing.T) {
	var f file
	read(t, "rights", &f)
	answer(t, f)
	b, err := Read(f.Bundle)
	if err != nil || len(f.Choices) == 0 {
		t.Fatal(err)
	}
	for _, c := range f.Choices {
		time := int64(f.Now["time"].(float64))
		if c.Time != nil {
			time = *c.Time
		}
		if got := b.Choices(c.Who, time); !slices.Equal(got, c.Are) {
			t.Errorf("%s: %q, want %q", c.Says, got, c.Are)
		}
	}
}

func TestByChance(t *testing.T) {
	var all []file
	read(t, "rights-by-chance", &all)
	if len(all) == 0 {
		t.Fatal("none")
	}
	for _, f := range all {
		answer(t, f)
	}
}

// What this kit does not know is refused, not left out.
func TestStrangeBundles(t *testing.T) {
	var f file
	read(t, "rights", &f)
	const hash = "89e7c0707c533c4234129f9c2c12b0ec09f9d2f76effe92fe4cd8ecaf3d5c5f3"
	text := strings.Replace(string(f.Bundle), `"format": 1`, `"format": 2, "keys": {"k1": {"sub": "ada", "name": "claude", "agent": true, "until": 7, "actions": ["a"], "secrets": [{"hash": "`+hash+`", "until": 8}]}}`, 1)
	for _, c := range [][2]string{
		{`"format": 2`, `"format": 1`},
		{`"format": 2`, `"format": 3`},
		{`"keys"`, `"kyes"`},
		{`"sub": "ada", `, ``},
		{`"name": "claude", `, ``},
		{`"agent": true, `, ``},
		{`"actions": ["a"], `, ``},
		{`"until": 7`, `"since": 7`},
		{`"until": 8`, `"since": 8`},
		{hash, hash[2:]},
		{hash, "zz" + hash[2:]},
		{`"format": 2`, `"format": 2, "news": 1`},
		{`"level": "read"`, `"level": "look"`},
		{`"proof": "again"`, `"proof": "blood"`},
		{`"person_only"`, `"person_onyl"`},
		{`"signed_in_within"`, `"weather"`},
		{`"passkey"`, `"password"`},
		{`"everybody"`, `"nobody"`},
		{`192.168.0.0/16`, `192.168.0.0/33`},
		{`192.168.0.0/16`, `::ffff:192.168.0.0/16`},
		{`192.168.0.0/16`, `home`},
		{`"everything": true`, `"everything": false`},
		{`"until": 1814313600`, `"until": "June"`},
		{`"fresh"`, `"stale"`},
	} {
		if !strings.Contains(text, c[0]) {
			t.Fatal(c[0])
		}
		if _, err := Read([]byte(strings.Replace(text, c[0], c[1], 1))); err == nil {
			t.Errorf("%s -> %s is taken", c[0], c[1])
		}
	}
	b, err := Read([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if k := b.Issued["k1"]; b.Format != 2 || k.Sub != "ada" || !k.Agent || *k.Until != 7 || k.Secrets[0].Hash[0] != 0x89 || *k.Secrets[0].Until != 8 {
		t.Errorf("%+v", k)
	}
	if b, err := Read(f.Bundle); err != nil || b.Format != 1 || len(b.Issued) != 0 {
		t.Error(err)
	}
}

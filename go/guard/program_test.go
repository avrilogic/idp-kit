package guard_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"code.jeanavril.com/jean/idp-kit/go/guard"
	"code.jeanavril.com/jean/idp-kit/go/oidctest"
	"code.jeanavril.com/jean/idp-kit/go/rights"
)

// The cases of cases/programs.json, which the Rust crate passes as well, and what
// becomes of a program over time.

type programFile struct {
	About string `json:"about"`
	// Key is the one of digest.
	Key         map[string]string `json:"key"`
	Audience    string            `json:"audience"`
	Programs    map[string]any    `json:"programs"`
	ProofsAbout string            `json:"proofs_about"`
	Proofs      []struct {
		Says     string            `json:"says"`
		Mode     string            `json:"mode"`
		Takes    *bool             `json:"takes"`
		Text     string            `json:"text"`
		Header   map[string]any    `json:"header"`
		Claims   map[string]any    `json:"claims"`
		Sign     string            `json:"sign"`
		Longer   int               `json:"longer"`
		Twice    bool              `json:"twice"`
		Heard    int64             `json:"heard"`
		Switches oidctest.Switches `json:"switches"`
		Asks     bool              `json:"asks"`
		By       string            `json:"by"`
		Status   int               `json:"status"`
		Reason   string            `json:"reason"`
	} `json:"proofs"`
	Questions []struct {
		Says    string         `json:"says"`
		Mode    string         `json:"mode"`
		Program string         `json:"program"`
		By      string         `json:"by"`
		Action  string         `json:"action"`
		Thing   []string       `json:"thing"`
		Now     circumstances  `json:"now"`
		Heard   int64          `json:"heard"`
		Log     string         `json:"log"`
		Person  string         `json:"person"`
		JSON    map[string]any `json:"json"`
		Logs    string         `json:"logs"`
	} `json:"questions"`
}

func programCases(t *testing.T) (p programFile, bundle map[string]any, manifest []byte) {
	t.Helper()
	raw, err := os.ReadFile("../../cases/programs.json")
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil || len(p.Proofs) == 0 || len(p.Questions) == 0 {
		t.Fatal(err)
	}
	f, manifest := cases(t)
	bundle = f.withKeys()
	bundle["format"], bundle["audience"], bundle["programs"] = 3, p.Audience, p.Programs
	return p, bundle, manifest
}

func change(said, changes map[string]any) {
	for name, change := range changes {
		in, isTime := change.(map[string]any)
		if seconds, there := in["in"].(float64); isTime && there {
			said[name] = time.Now().Unix() + int64(seconds)
		} else if change == nil {
			delete(said, name)
		} else {
			said[name] = change
		}
	}
}

func (p programFile) sign(t *testing.T, header, claims map[string]any, longer int, sign string) string {
	t.Helper()
	now := time.Now().Unix()
	top := map[string]any{"alg": "ES256", "typ": "idp-program+jwt"}
	body := map[string]any{"iss": "digest", "sub": "digest", "aud": p.Audience, "iat": now, "exp": now + 60, "jti": "one of many"}
	change(top, header)
	change(body, claims)
	if longer > 0 {
		body["more"] = strings.Repeat("x", longer)
	}
	encode := base64.RawURLEncoding.EncodeToString
	said := encode(text(t, top)) + "." + encode(text(t, body))
	number := func(name string) []byte {
		raw, err := base64.RawURLEncoding.DecodeString(p.Key[name])
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var key *ecdsa.PrivateKey
	var err error
	switch sign {
	case "missing":
		return said
	case "nobody":
		return said + "."
	case "public":
		mac := hmac.New(sha256.New, slices.Concat([]byte{4}, number("x"), number("y")))
		mac.Write([]byte(said))
		return said + "." + encode(mac.Sum(nil))
	case "stranger":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "":
		key, err = ecdsa.ParseRawPrivateKey(elliptic.P256(), number("d"))
	default:
		t.Fatal(sign)
	}
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(said))
	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return said + "." + encode(slices.Concat(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))))
}

func modeOf(text string) guard.Mode {
	if text == "" {
		return guard.Idp
	}
	return guard.Mode(text)
}

func TestProofs(t *testing.T) {
	p, bundle, manifest := programCases(t)
	for _, c := range p.Proofs {
		t.Run(c.Says, func(t *testing.T) {
			t.Parallel()
			there := idp(t)
			switches := c.Switches
			switches.Rights = bundle
			// Then nobody hears idp any later.
			switches.Silent = !c.Asks
			there.Set(switches)
			g, l := start(t, manifest, there, modeOf(c.Mode), rowOf(t, c.Heard, bundle))
			if c.Takes == nil || *c.Takes {
				g.TakesPrograms()
			}
			proof := p.sign(t, c.Header, c.Claims, c.Longer, c.Sign)
			header := "Bearer " + proof
			if c.Text != "" {
				header = strings.ReplaceAll(c.Text, "{proof}", proof)
			}
			who, refused := g.Caller(t.Context(), header)
			if c.Twice {
				if who.Program == nil {
					t.Errorf("%+v %v", who, refused)
				}
				who, refused = g.Caller(t.Context(), header)
			}
			switch {
			case c.By != "":
				if refused != nil || who.Machine != nil || who.Program == nil || who.Program.ID != "digest" || who.Program.By() != c.By {
					t.Errorf("%+v %v", who, refused)
				}
			case c.Status != 0:
				if who != (guard.Caller{}) || refused == nil || refused.Reason != c.Reason || refused.Status() != c.Status {
					t.Errorf("%+v %v", who, refused)
				}
			case who != (guard.Caller{}) || refused != nil:
				t.Errorf("%+v %v", who, refused)
			}
			// Whoever knows no programs takes none for a key or a person.
			if m, refused := g.Machine(t.Context(), header); m != nil || refused != nil {
				t.Errorf("%+v %v", m, refused)
			}
			signed := proof[strings.LastIndex(proof, ".")+1:]
			if said := fmt.Sprintf("%+v %v %q", who, refused, l.with("")); len(signed) > 9 && strings.Contains(said, signed) {
				t.Error("the proof is said")
			}
		})
	}
}

func TestWhatProgramsMayDo(t *testing.T) {
	p, bundle, manifest := programCases(t)
	there := idp(t)
	there.Set(oidctest.Switches{Silent: true})
	for _, q := range p.Questions {
		t.Run(q.Says, func(t *testing.T) {
			g, l := start(t, manifest, there, modeOf(q.Mode), rowOf(t, q.Heard, bundle))
			all := g.TakesPrograms().Programs()
			i := slices.IndexFunc(all, func(p *guard.Program) bool { return p.ID == q.Program })
			if i < 0 || all[i].By() != q.By {
				t.Fatalf("%+v", all)
			}
			// Twice, and it is logged once.
			g.CheckProgram(all[i], q.Action, things(q.Thing), q.Now.read())
			d := g.CheckProgram(all[i], q.Action, things(q.Thing), q.Now.read())
			if d.ForLog() != q.Log {
				t.Errorf("%s, want %s", d.ForLog(), q.Log)
			}
			said := ""
			if refusal := d.ForPerson(); refusal != nil {
				said = refusal.String()
			}
			if said != q.Person || d.Yes() != (q.Person == "") || d.Challenge(nil) != "" {
				t.Errorf("%s, want %s; %s", said, q.Person, d.Challenge(nil))
			}
			var got map[string]any
			if err := json.Unmarshal(text(t, d.ForPerson()), &got); err != nil || q.JSON != nil && !reflect.DeepEqual(got, q.JSON) {
				t.Errorf("%v, want %v", got, q.JSON)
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

func comesIn(t *testing.T, g *guard.Guard, header string) *guard.Program {
	t.Helper()
	who, refused := g.Caller(t.Context(), header)
	if who.Machine != nil || (who.Program == nil) == (refused == nil) {
		t.Fatalf("%+v %v", who, refused)
	}
	return who.Program
}

func does(g *guard.Guard, p *guard.Program, action string) bool {
	return g.CheckProgram(p, action, []rights.Thing{{Kind: "notebook", ID: "42"}}, rights.Now{}).Yes()
}

func TestAProgramLives(t *testing.T) {
	there, g, _ := running(t, &row{})
	g.TakesPrograms()
	ends := func(began time.Time) {
		t.Helper()
		if took := time.Since(began); took > 3*time.Second {
			t.Error(took)
		}
	}

	// It comes in the moment it was given a role.
	there.GiveProgram("digest", "reader")
	began := time.Now()
	digest := comesIn(t, g, there.Proof("digest"))
	ends(began)
	if digest == nil || *digest != (guard.Program{ID: "digest", Name: "digest"}) {
		t.Fatalf("%+v", digest)
	}
	if !does(g, digest, "notebook.read") || does(g, digest, "page.edit") {
		t.Error("it may not read, or it may write")
	}
	once := there.Proof("digest")
	if comesIn(t, g, once) == nil || comesIn(t, g, once) != nil {
		t.Error("a proof is not good once")
	}

	// A key goes its own way, and so does whoever brings nothing.
	who, refused := g.Caller(t.Context(), "Bearer "+there.MakeKey(claude))
	if refused != nil || who.Program != nil || who.Machine == nil || who.Machine.Name != "claude" {
		t.Errorf("%+v %v", who, refused)
	}
	if who, refused := g.Caller(t.Context(), ""); refused != nil || who != (guard.Caller{}) {
		t.Errorf("%+v %v", who, refused)
	}

	// Connected anew: with the new key at once, and no more with the old one.
	old := there.Proof("digest")
	there.ConnectProgramAnew("digest")
	began = time.Now()
	if comesIn(t, g, there.Proof("digest")) == nil {
		t.Error("its new key is not known")
	}
	ends(began)
	if comesIn(t, g, old) != nil {
		t.Error("its old key goes on")
	}

	// Another role, and then none.
	begun := there.Proof("digest")
	there.GiveProgram("digest", "editor")
	until(t, func() string { return "its new role does not come" }, func() bool { return does(g, digest, "page.edit") })
	there.TakeProgram("digest")
	until(t, func() string { return "it goes on" }, func() bool { return !does(g, digest, "notebook.read") })
	if comesIn(t, g, begun) != nil || len(g.Programs()) != 0 {
		t.Error("it comes in without a role")
	}
	until(t, func() string { return fmt.Sprintf("came: %q", there.ProgramsUsed()) }, func() bool {
		return slices.Contains(there.ProgramsUsed(), "digest")
	})
}

// Whoever lets no programs in does not make idp offer them, and an idp from before
// knows none. When it is a newer one they come, though the rights are the same.
func TestOnlyWhoTakesThemInHearsOfPrograms(t *testing.T) {
	r := &row{}
	there, g, l := running(t, r)
	says := func(name, want string) {
		t.Helper()
		got := func() string { return there.Said("/permissions/bundle").Get(name) }
		until(t, func() string { return name + " is " + got() }, func() bool { return got() == want })
	}
	there.GiveProgram("digest", "reader")
	l.waitFor(t, "rights 1.3 are here")
	says("have", "1.3")
	says("reads", "2")
	if strings.Contains(r.text(), "digest") || len(g.Programs()) != 0 || comesIn(t, g, there.Proof("digest")) != nil {
		t.Error("it hears of programs")
	}

	there.Set(oidctest.Switches{Rights: map[string]any{"format": 2, "programs": nil, "audience": nil}})
	g.TakesPrograms()
	says("reads", "3")
	if comesIn(t, g, there.Proof("digest")) != nil || !writes(g, "ada") || len(g.Programs()) != 0 {
		t.Error("ada may not, or there are programs")
	}

	// It goes away, and a newer one comes back.
	there.Set(oidctest.Switches{Down: true})
	l.waitFor(t, "no news about rights: idp says 502")
	there.Set(oidctest.Switches{})
	until(t, func() string { return "no programs come" }, func() bool { return len(g.Programs()) == 1 })
	if at := g.Standing().At.String(); at != "1.3" || comesIn(t, g, there.Proof("digest")) == nil {
		t.Error(at)
	}
}

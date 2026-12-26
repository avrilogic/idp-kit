package guard_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"code.jeanavril.com/jean/idp-kit/go/guard"
	"code.jeanavril.com/jean/idp-kit/go/oidctest"
	"code.jeanavril.com/jean/idp-kit/go/rights"
)

func TestMachines(t *testing.T) {
	f, manifest := cases(t)
	for _, c := range f.Machines {
		t.Run(c.Says, func(t *testing.T) {
			t.Parallel()
			there := idp(t)
			switches := c.Switches
			switches.Rights = f.withKeys()
			// Then nobody hears idp any later.
			switches.Silent = !c.Asks
			there.Set(switches)
			g, l := start(t, manifest, there, guard.Mode(c.Mode), rowOf(t, c.Heard, f.withKeys()))
			m, refused := g.Machine(t.Context(), c.Authorization)
			switch {
			case c.Key != "":
				if refused != nil || !reflect.DeepEqual(m, f.machine(c.Key)) || m.By("Jean") != c.By {
					t.Errorf("%+v %v", m, refused)
				}
			case c.Status != 0:
				if m != nil || refused == nil || refused.String() != c.Reason || refused.Status() != c.Status {
					t.Errorf("%+v %v", m, refused)
				}
			case m != nil || refused != nil:
				t.Errorf("%+v %v", m, refused)
			}
			_, secret, _ := strings.Cut(c.Authorization, "f701_")
			if said := fmt.Sprintf("%v %+v %#v %q", m, g, refused, l.with("")); secret != "" && strings.Contains(said, secret) {
				t.Error("the secret is said")
			}
		})
	}
}

func TestResources(t *testing.T) {
	f, _ := cases(t)
	for _, c := range f.Resources {
		r, err := guard.NewResource(c.Resource, c.Issuer)
		if c.Wrong != "" {
			if err == nil || err.Error() != c.Wrong {
				t.Errorf("%s: %v", c.Says, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.Says, err)
		}
		var said map[string]any
		if err := json.Unmarshal(r.JSON(), &said); err != nil || !reflect.DeepEqual(said, c.JSON) || r.Path() != c.Path {
			t.Errorf("%s: %s %s %v", c.Says, r.Path(), r.JSON(), err)
		}
		if nothing, refused := guard.Challenge(nil, r), guard.Challenge(&guard.KeyRefused{}, r); nothing != c.Nothing || refused != c.Refused {
			t.Errorf("%s: %s, %s", c.Says, nothing, refused)
		}
	}
	if a, b := guard.Challenge(nil, nil), guard.Challenge(&guard.KeyRefused{}, nil); a != "Bearer" || b != `Bearer error="invalid_token"` {
		t.Error(a, b)
	}
}

var claude = oidctest.Machine{Sub: "ada", Name: "claude", Agent: true, Actions: []string{"page.edit"}}

// running is a guard that has heard idp, which made a key before.
func running(t *testing.T, r *row) (*oidctest.Provider, *guard.Guard, *lines) {
	t.Helper()
	_, manifest := cases(t)
	there := idp(t)
	there.Give("ada", "admin")
	g, l := start(t, manifest, there, guard.Idp, r)
	l.waitFor(t, "rights 1.2 are here")
	return there, g, l
}

func good(t *testing.T, g *guard.Guard, text string) bool {
	t.Helper()
	m, refused := g.Machine(t.Context(), "Bearer "+text)
	if m == nil && refused == nil {
		t.Fatal("this is no key")
	}
	return m != nil
}

func TestAKeyLives(t *testing.T) {
	r := &row{}
	there, g, l := running(t, r)

	// It works the moment it was made.
	began := time.Now()
	text := there.MakeKey(claude)
	if !good(t, g, text) || time.Since(began) > 3*time.Second {
		t.Fatal(time.Since(began))
	}
	m, _ := g.Machine(t.Context(), "Bearer "+text)
	edits := func(g *guard.Guard) bool {
		return g.Check(guard.Account{ID: "7", Machine: m}, "page.edit", []rights.Thing{{Kind: "notebook", ID: "42"}}, rights.Now{}).Yes()
	}
	if !edits(g) {
		t.Error("it may not write")
	}

	// Another secret, and both are good for a while.
	next := there.NewSecret(text, time.Hour)
	if !good(t, g, next) || !good(t, g, text) {
		t.Error("one of the two is not good")
	}
	there.Later(2 * time.Hour)
	if good(t, g, text) || !good(t, g, next) {
		t.Error("the old one is good, or the new one is not")
	}

	// After a restart without idp it is still known, for a day, like the rights.
	there.Set(oidctest.Switches{Down: true})
	_, manifest := cases(t)
	again, _ := start(t, manifest, there, guard.Idp, &row{saved: []byte(r.text())})
	if !good(t, again, next) || !edits(again) {
		t.Error("it is forgotten")
	}
	there.Later(25 * time.Hour)
	if _, refused := again.Machine(t.Context(), "Bearer "+next); refused == nil || !refused.Away || edits(again) {
		t.Error(refused)
	}
	there.Set(oidctest.Switches{})
	until(t, func() string { return "it is not good again" }, func() bool { return good(t, g, next) })

	there.EndKey(next)
	until(t, func() string { return "it goes on" }, func() bool { return !good(t, g, next) })
	if said := strings.Join(l.with(""), " "); strings.Contains(said, text[38:]) || strings.Contains(said, next[38:]) || strings.Contains(r.text(), next[38:]) {
		t.Error("a secret is said or kept")
	}
}

// Whoever tries keys out does not make the program ask more than once a second,
// and what is no key at all not even that.
func TestIdpIsAskedOnceForAll(t *testing.T) {
	there, g, _ := running(t, &row{})
	text := there.MakeKey(claude)
	if !good(t, g, text) {
		t.Fatal("it is not known")
	}
	there.EndKey(text)
	until(t, func() string { return "it goes on" }, func() bool { return !good(t, g, text) })

	before, began := there.Asked("/permissions/bundle"), time.Now()
	for range 20 {
		good(t, g, text[:40]+"aaaa"+text[44:])
	}
	if took := time.Since(began); took > 500*time.Millisecond || there.Asked("/permissions/bundle")-before > 1 {
		t.Errorf("%s, asked %d times", took, there.Asked("/permissions/bundle")-before)
	}

	before, began = there.Asked("/permissions/bundle"), time.Now()
	for range 3 {
		var all sync.WaitGroup
		for range 20 {
			all.Go(func() { good(t, g, text) })
		}
		all.Wait()
	}
	// Each of the three is one question, and so is the one that waits between two.
	took, asked := time.Since(began), there.Asked("/permissions/bundle")-before
	if took < 1500*time.Millisecond || took > 5*time.Second || asked > 7 {
		t.Errorf("%s, asked %d times", took, asked)
	}
}

func TestIdpHearsWhatIsUsed(t *testing.T) {
	there, g, l := running(t, &row{})
	one, two := there.MakeKey(claude), there.MakeKey(claude)
	if !good(t, g, one) || !good(t, g, one) {
		t.Fatal("it is not known")
	}
	said := func() string { return fmt.Sprintf("used: %q", there.Used()) }
	there.Give("bob") // the question under way ends, and the next one says it
	until(t, said, func() bool { return slices.Contains(there.Used(), one[5:37]) })

	// Idp is away when it would be told.
	there.Set(oidctest.Switches{Down: true})
	good(t, g, two)
	l.waitFor(t, "no news about rights: idp says 502")
	good(t, g, two)
	time.Sleep(1500 * time.Millisecond)
	if slices.Contains(there.Used(), two[5:37]) {
		t.Fatal(said())
	}
	there.Set(oidctest.Switches{})
	until(t, said, func() bool { return slices.Contains(there.Used(), two[5:37]) })
}

// An idp from before knows no keys, and all the rest goes on. When it is a newer
// one, its keys come, though the rights are the same.
func TestAnIdpThatKnowsNoKeys(t *testing.T) {
	_, manifest := cases(t)
	there, r := idp(t), &row{}
	there.Set(oidctest.Switches{Format1: true})
	there.Give("ada", "admin")
	text := there.MakeKey(claude)
	g, l := start(t, manifest, there, guard.Idp, r)
	l.waitFor(t, "rights 1.3 are here")
	if !writes(g, "ada") || good(t, g, text) || strings.Contains(r.text(), "keys") {
		t.Error("ada may not, or there are keys")
	}
	there.Set(oidctest.Switches{})
	again, _ := start(t, manifest, there, guard.Idp, &row{saved: []byte(r.text())})
	if !writes(again, "ada") {
		t.Error("ada may not")
	}
	until(t, func() string { return "no keys come" }, func() bool { return len(again.Bundle().Issued) == 1 })
}

// notes is a program with sessions, an API and MCP, as docu/use.md says it.
func notes(g *guard.Guard, mcp *guard.Resource) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+mcp.Path(), func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(mcp.JSON())
	})
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		m, refused := g.Machine(r.Context(), r.Header.Get("Authorization"))
		if m == nil {
			status := http.StatusUnauthorized
			if refused != nil {
				status = refused.Status()
			}
			if status == http.StatusUnauthorized {
				w.Header().Set("WWW-Authenticate", guard.Challenge(refused, mcp))
			}
			w.WriteHeader(status)
			return
		}
		account := guard.Account{ID: "7", Machine: m} // by m.Sub
		d := g.Check(account, "page.edit", []rights.Thing{{Kind: "notebook", ID: "42"}}, rights.Now{})
		if no := d.ForPerson(); no != nil {
			if more := d.Challenge(mcp); more != "" {
				w.Header().Set("WWW-Authenticate", more)
			}
			http.Error(w, no.String(), http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, "written by "+m.By("Ada"))
	})
	return mux
}

func TestAProgramWithMCP(t *testing.T) {
	there, g, _ := running(t, &row{})
	server := httptest.NewUnstartedServer(nil)
	mcp, err := guard.NewResource("http://"+server.Listener.Addr().String()+"/mcp", there.URL)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = notes(g, mcp)
	server.Start()
	defer server.Close()
	call := func(token string) (int, string, string) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/mcp", nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, res.Header.Get("WWW-Authenticate"), string(body)
	}
	read := func(address string) (said struct {
		Servers []string `json:"authorization_servers"`
		Issuer  string   `json:"issuer"`
	}) {
		t.Helper()
		res, err := http.Get(address)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		if err := json.NewDecoder(res.Body).Decode(&said); err != nil {
			t.Fatal(err)
		}
		return said
	}

	// An app finds idp by itself, and its owner says yes there.
	status, challenge, _ := call("")
	_, at, _ := strings.Cut(challenge, `resource_metadata="`)
	at, _, _ = strings.Cut(at, `"`)
	servers := read(at).Servers
	if status != http.StatusUnauthorized || len(servers) != 1 {
		t.Fatal(status, challenge)
	}
	if said := read(strings.Replace(servers[0], "/agents", "/.well-known/oauth-authorization-server/agents", 1)); said.Issuer != servers[0] {
		t.Error(said)
	}
	access, refresh := there.Connect(claude)
	if status, _, body := call(access); status != http.StatusOK || body != "written by Ada (agent: claude)" {
		t.Error(status, body)
	}
	if status, challenge, _ := call(refresh); status != http.StatusUnauthorized || !strings.HasPrefix(challenge, `Bearer error="invalid_token", resource_metadata="`) {
		t.Error(status, challenge)
	}
	reads := claude
	reads.Actions = []string{"notebook.read"}
	more := `Bearer error="insufficient_scope", resource_metadata="` + at + `", scope="change"`
	if status, challenge, body := call(there.MakeKey(reads)); status != http.StatusForbidden || challenge != more || !strings.Contains(body, "(page.edit)") {
		t.Error(status, challenge, body)
	}
}

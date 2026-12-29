package idpkit_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	idpkit "code.jeanavril.com/jean/idp-kit/go"
	"code.jeanavril.com/jean/idp-kit/go/oidctest"
	"code.jeanavril.com/jean/idp-kit/go/rights"
)

// The cases of cases/, which the Rust crate passes as well.

const back = "http://localhost/back"

func cases[T any](t *testing.T, file string) []T {
	t.Helper()
	raw, err := os.ReadFile("../cases/" + file + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var all []T
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&all); err != nil || len(all) == 0 {
		t.Fatalf("%s: %d cases, %v", file, len(all), err)
	}
	return all
}

// run plays one case against a provider and a service of its own.
func run(t *testing.T, wish idpkit.Wish, s oidctest.Switches) (string, idpkit.Person, error) {
	t.Helper()
	there := oidctest.New()
	defer there.Close()
	there.Set(s)
	p, err := idpkit.New(there.Settings(back))
	if err != nil {
		t.Fatal(err)
	}
	address, trip, err := p.Begin(t.Context(), wish)
	if err != nil {
		return "", idpkit.Person{}, err
	}
	who, err := p.Finish(t.Context(), trip, there.Visit(address))
	if there.Asked("/token") > 1 {
		t.Error("a code works once")
	}
	return address, who, err
}

func check(t *testing.T, name string, err error, want string) {
	t.Helper()
	got := "ok"
	if r, ok := errors.AsType[*idpkit.Refusal](err); ok {
		got = string(r.Kind)
	} else if err != nil {
		t.Errorf("%s: %v is no refusal", name, err)
	}
	if got != want {
		t.Errorf("%s: %s (%v), want %s", name, got, err, want)
	}
	t.Logf("%-46s %v", name, err)
}

func TestTokensAndAnswers(t *testing.T) {
	for _, file := range []string{"tokens", "answers"} {
		for _, c := range cases[struct {
			Name     string
			Switches oidctest.Switches
			Want     string
		}](t, file) {
			_, _, err := run(t, idpkit.SignIn, c.Switches)
			check(t, c.Name, err, c.Want)
		}
	}
}

func TestDiscovery(t *testing.T) {
	wishes := map[string]idpkit.Wish{"sign_up": idpkit.SignUp, "again": idpkit.Again}
	for _, c := range cases[struct {
		Name, Wish string
		Switches   oidctest.Switches
		Prompt     string
		Want       string
	}](t, "discovery") {
		address, _, err := run(t, wishes[c.Wish], c.Switches)
		check(t, c.Name, err, c.Want)
		u, _ := url.Parse(address)
		if got := u.Query().Get("prompt"); got != c.Prompt {
			t.Errorf("%s (%s): prompt %q, want %q", c.Name, c.Wish, got, c.Prompt)
		}
	}
}

// A provider that a stranger has named leads nowhere inside.
func TestPublic(t *testing.T) {
	for _, c := range cases[struct {
		Name, Issuer, Wish string
		Switches           oidctest.Switches
		Want               string
	}](t, "public") {
		there := oidctest.New()
		there.Set(c.Switches)
		s := there.Settings(back)
		if c.Issuer != "" {
			s.Issuer = c.Issuer
		}
		wish := idpkit.SignIn
		if c.Wish == "separate" {
			wish = idpkit.ToSeparate("sub-1")
		}
		p, err := idpkit.NewPublic(s)
		if err != nil {
			if c.Want != "wrong" || !strings.HasPrefix(err.Error(), "issuer ") {
				t.Errorf("%s: %v", c.Name, err)
			}
			there.Close()
			continue
		}
		address, trip, err := p.Begin(t.Context(), wish)
		if err == nil {
			_, err = p.Finish(t.Context(), trip, there.Visit(address))
		}
		there.Close()
		check(t, c.Name, err, c.Want)
		// Nobody listens there either, and that would be no reason.
		if err != nil && !strings.Contains(err.Error(), "no public address") {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
}

func TestPeople(t *testing.T) {
	for _, c := range cases[struct {
		Name     string
		Switches oidctest.Switches
		Person   struct {
			Subject, Email, Name string
			Username, Session    *string
			Language             string
			With                 []string
		}
	}](t, "people") {
		_, who, err := run(t, idpkit.SignIn, c.Switches)
		if err != nil || !strings.HasPrefix(who.Issuer, "http://127.0.0.1:") {
			t.Errorf("%s: %+v, %v", c.Name, who, err)
		}
		if who.Subject != c.Person.Subject || who.Email != c.Person.Email || who.Name != c.Person.Name {
			t.Errorf("%s: %+v, want %+v", c.Name, who, c.Person)
		}
		if s := c.Person.Session; s != nil && (who.Session != *s || who.Username != *c.Person.Username || who.Language != c.Person.Language || !slices.Equal(who.With, c.Person.With)) {
			t.Errorf("%s: %+v, want %+v", c.Name, who, c.Person)
		}
	}
}

func TestProving(t *testing.T) {
	names := map[rights.Factor]string{rights.Password: "password", rights.SecondFactor: "second_factor", rights.Passkey: "passkey"}
	for _, c := range cases[struct {
		Name, Needed string
		Switches     oidctest.Switches
		Asks         map[string]string
		Want, With   string
	}](t, "proving") {
		there := oidctest.New()
		there.Set(c.Switches)
		p, err := idpkit.New(there.Settings(back))
		if err != nil {
			t.Fatal(err)
		}
		needed, err := rights.ParseNeed(c.Needed)
		if err != nil {
			t.Fatal(err)
		}
		address, trip, err := p.Prove(t.Context(), needed, "sub-1")
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(address)
		sent := map[string]string{}
		for _, name := range []string{"prompt", "max_age", "acr_values"} {
			if u.Query().Has(name) {
				sent[name] = u.Query().Get(name)
			}
		}
		if c.Asks != nil && !maps.Equal(sent, c.Asks) {
			t.Errorf("%s: asks %v, want %v", c.Name, sent, c.Asks)
		}
		// As it comes out of the program's store.
		kept, _ := json.Marshal(trip)
		trip = idpkit.Trip{}
		if err := json.Unmarshal(kept, &trip); err != nil {
			t.Fatal(err)
		}
		who, err := p.Finish(t.Context(), trip, there.Visit(address))
		there.Close()
		check(t, c.Name, err, c.Want)
		if err != nil {
			continue
		}
		now := who.SignedIn.Now(netip.MustParseAddr("192.0.2.7"))
		if !needed.Met(now) || !now.From.IsValid() || names[now.With] != c.With {
			t.Errorf("%s: %+v, want %q", c.Name, now, c.With)
		}
	}
}

func TestOwnPath(t *testing.T) {
	for _, c := range cases[struct{ Next, Want string }](t, "paths") {
		if got := idpkit.OwnPath(c.Next); got != c.Want {
			t.Errorf("%q: %q, want %q", c.Next, got, c.Want)
		}
	}
	if got := idpkit.OwnPath("/" + strings.Repeat("a", 2000)); got != "/" {
		t.Error("a path without end")
	}
}

func TestSettings(t *testing.T) {
	or := func(given *string, usual string) string {
		if given != nil {
			return *given
		}
		return usual
	}
	for _, c := range cases[struct {
		Name             string
		Issuer, Redirect *string
		ClientID         *string `json:"client_id"`
		ClientSecret     *string `json:"client_secret"`
		Wrong            string
	}](t, "settings") {
		_, err := idpkit.New(idpkit.Settings{
			Issuer: or(c.Issuer, "https://id.example"), ClientID: or(c.ClientID, "service"),
			ClientSecret: idpkit.Secret(or(c.ClientSecret, "secret")),
			Redirect:     or(c.Redirect, "https://service.example/auth/idp/callback"),
		})
		if (err == nil) != (c.Wrong == "") || (err != nil && !strings.HasPrefix(err.Error(), c.Wrong)) {
			t.Errorf("%s: %v, want %q", c.Name, err, c.Wrong)
		}
	}
}

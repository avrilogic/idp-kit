package idpkit_test

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	idpkit "code.jeanavril.com/jean/idp-kit/go"
	"code.jeanavril.com/jean/idp-kit/go/oidctest"
)

// Accounts from services: cases/typing.json, passwords.json and moves.json, which
// the Rust crate passes as well.

var browser = netip.MustParseAddr("::ffff:192.0.2.7")

func or(given *string, usual string) string {
	if given != nil {
		return *given
	}
	return usual
}

// here is a program with a provider that misbehaves.
func here(t *testing.T, s oidctest.Switches) (*oidctest.Provider, *idpkit.Provider) {
	t.Helper()
	there := oidctest.New()
	t.Cleanup(there.Close)
	there.Set(s)
	p, err := idpkit.New(there.Settings(back))
	if err != nil {
		t.Fatal(err)
	}
	return there, p
}

// says compares the reason and the sentence, too.
func says(t *testing.T, name string, err error, want, reason, tell string) {
	t.Helper()
	check(t, name, err, want)
	if r, ok := errors.AsType[*idpkit.Refusal](err); ok && (r.Reason != reason || r.Tell != tell) {
		t.Errorf("%s: %q and %q, want %q and %q", name, r.Reason, r.Tell, reason, tell)
	}
}

func TestTyping(t *testing.T) {
	for _, c := range cases[struct {
		Name                     string
		Address, Password, Right *string
		Switches                 oidctest.Switches
		Want, Reason             string
		Asked                    *int
	}](t, "typing") {
		there, p := here(t, c.Switches)
		if c.Right != nil {
			there.SetPassword(*c.Right)
		}
		address, password := or(c.Address, "ada@example.org"), idpkit.NewPassword(or(c.Password, oidctest.Password))
		typed, err := p.SignInHere(t.Context(), idpkit.Typing{Address: address, Password: password, From: browser, UserAgent: "Tests/1\r\n"})
		if c.Want == "browser" && err == nil {
			if typed.Person != nil || !strings.HasPrefix(typed.Address, there.URL+"/authorize?") || strings.Contains(typed.Address, "ada") {
				t.Errorf("%s: %+v", c.Name, typed)
			}
			who, err := p.Finish(t.Context(), typed.Trip, there.Visit(typed.Address))
			if hint := there.Said("/authorize").Get("login_hint"); err != nil || who.Subject != "sub-1" || hint != address {
				t.Errorf("%s: %+v, %v, %q", c.Name, who, err, hint)
			}
			continue
		}
		says(t, c.Name, err, c.Want, c.Reason, "")
		if err == nil && (typed.Address != "" || typed.Person.Subject != "sub-1" || typed.Person.Session == "" || typed.Trip.Nonce == "") {
			t.Errorf("%s: %+v", c.Name, typed)
		}
		// The password goes there once.
		want := 1
		if c.Asked != nil {
			want = *c.Asked
		}
		if got := there.Asked("/oauth/challenge"); got != want {
			t.Errorf("%s: asked %d times, want %d", c.Name, got, want)
		}
		if q := there.Said("/oauth/challenge"); want == 1 && (q.Get("client_ip") != "192.0.2.7" || q.Get("user_agent") != "Tests/1" || q.Get("password") != or(c.Password, oidctest.Password)) {
			t.Errorf("%s: %v", c.Name, q)
		}
		// Nothing is left of it, however it ended.
		_, err = p.SignInHere(t.Context(), idpkit.Typing{Address: address, Password: password, From: browser})
		says(t, "once more", err, "wrong", "there is no address or no password", "")
	}
}

func TestPasswords(t *testing.T) {
	const another = "another good password"
	for _, c := range cases[struct {
		Name                      string
		Session, Current, New     *string
		Switches                  oidctest.Switches
		Want, There, Tell, Reason string
		Asked                     *int
	}](t, "passwords") {
		there, p := here(t, oidctest.Switches{})
		in := func(password string) (idpkit.Person, error) {
			typed, err := p.SignInHere(t.Context(), idpkit.Typing{Address: "ada@example.org", Password: idpkit.NewPassword(password), From: browser})
			if err != nil {
				return idpkit.Person{}, err
			}
			return *typed.Person, nil
		}
		who, err := in(oidctest.Password)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := in(oidctest.Password); err != nil {
			t.Fatal(err)
		}
		there.Set(c.Switches)
		// The description is kept: another one needs another program.
		if p, err = idpkit.New(there.Settings(back)); err != nil {
			t.Fatal(err)
		}
		change := idpkit.Change{
			Session: or(c.Session, who.Session), From: browser,
			Current: idpkit.NewPassword(or(c.Current, oidctest.Password)), New: idpkit.NewPassword(or(c.New, another)),
		}
		fill := strings.NewReplacer("{issuer}", there.URL).Replace
		at, err := p.ChangePassword(t.Context(), change)
		says(t, c.Name, err, c.Want, fill(c.Reason), c.Tell)
		if at != fill(c.There) {
			t.Errorf("%s: do it at %q, want %q", c.Name, at, fill(c.There))
		}
		want := 1
		if c.Asked != nil {
			want = *c.Asked
		}
		if got := there.Asked("/oauth/password"); got != want {
			t.Errorf("%s: asked %d times, want %d", c.Name, got, want)
		}
		there.Set(oidctest.Switches{})
		done := c.Want == "ok" && c.There == ""
		if _, err := in(another); (err == nil) != done {
			t.Errorf("%s: then the new one: %v", c.Name, err)
		}
		// Either the other session has ended, or no new one has begun.
		if left := there.Sessions("sub-1"); len(left) != 2 {
			t.Errorf("%s: %d sessions are left", c.Name, len(left))
		}
	}
}

func TestMoves(t *testing.T) {
	for _, c := range cases[struct {
		Name, Wish, Hint string
		Subject          *string
		Moving           idpkit.Moving
		Switches         oidctest.Switches
		Asks             map[string]string
		Want, Reason     string
		Purpose          idpkit.Purpose
	}](t, "moves") {
		there, p := here(t, c.Switches)
		wish, known := map[string]idpkit.Wish{
			"sign_in": idpkit.SignIn, "sign_up": idpkit.SignUp, "again": idpkit.Again,
			"move": idpkit.ToMove(c.Moving), "separate": idpkit.ToSeparate(or(c.Subject, "sub-1")),
		}[c.Wish]
		if !known {
			t.Fatal(c.Wish)
		}
		who, err := idpkit.Person{}, error(nil)
		address, trip, err := p.Begin(t.Context(), wish.Hint(c.Hint))
		if err == nil {
			// As it comes out of the program's store.
			kept, _ := json.Marshal(trip)
			trip = idpkit.Trip{}
			if err := json.Unmarshal(kept, &trip); err != nil {
				t.Fatal(err)
			}
			who, err = p.Finish(t.Context(), trip, there.Visit(address))
			asks, own := map[string]string{}, []string{"prompt", "login_hint", "idp_purpose", "move_email", "move_name", "move_hash", "move_administrative"}
			for _, name := range own {
				if q := there.Said("/authorize"); q.Has(name) {
					asks[name] = q.Get(name)
				}
			}
			if c.Asks != nil && !maps.Equal(asks, c.Asks) {
				t.Errorf("%s: asks %v, want %v", c.Name, asks, c.Asks)
			}
			// The browser carries nothing of an account.
			if u, _ := url.Parse(address); trip.Purpose != "" && (len(u.Query()) != 2 || !u.Query().Has("request_uri")) {
				t.Errorf("%s: the browser goes to %s", c.Name, address)
			}
		}
		says(t, c.Name, err, c.Want, c.Reason, "")
		if who.Purpose != c.Purpose {
			t.Errorf("%s: it was for %q, want %q", c.Name, who.Purpose, c.Purpose)
		}
	}
}

// A program that connected itself signs what it asks for, and trusts no address
// but idp's own.
func TestTypingWithAKey(t *testing.T) {
	there := provider(t)
	idp, _ := open(t, there.Line(), about(), &memory{})
	until(t, idp, is(idpkit.Connected))
	in := func(password string) (idpkit.Typed, error) {
		return idp.Provider().SignInHere(t.Context(), idpkit.Typing{Address: "ada@example.org", Password: idpkit.NewPassword(password), From: browser})
	}
	typed, err := in(oidctest.Password)
	if err != nil {
		t.Fatal(err)
	}
	at, err := idp.Provider().ChangePassword(t.Context(), idpkit.Change{
		Session: typed.Person.Session, From: browser,
		Current: idpkit.NewPassword(oidctest.Password), New: idpkit.NewPassword("another good password"),
	})
	if err != nil || at != "" {
		t.Errorf("%q, %v", at, err)
	}
	// Another program, that is told another address.
	there.Set(oidctest.Switches{Discovery: map[string]any{"authorization_challenge_endpoint": "https://evil.example/oauth/challenge"}})
	idp, _ = open(t, there.Line(), about(), &memory{})
	until(t, idp, is(idpkit.Connected))
	_, err = in("another good password")
	says(t, "elsewhere", err, "unavailable", `the provider names "https://evil.example/oauth/challenge", which is not for programs`, "")
}

func TestPasswordsAreNotPrinted(t *testing.T) {
	const secret = "geheim und lang"
	p := idpkit.NewPassword(secret)
	inside := struct {
		Shown  idpkit.Password
		hidden idpkit.Password
	}{p, p}
	typing := idpkit.Typing{Address: "ada", Password: p}
	change := idpkit.Change{Current: p, New: p}
	wish := idpkit.ToMove(idpkit.Moving{Name: "Ada", Hash: secret})
	var out bytes.Buffer
	for _, v := range []any{p, &p, inside, &inside, typing, &typing, change, &change, []any{p}, map[string]any{"a": p}, wish, &wish, []idpkit.Wish{wish}} {
		_, _ = fmt.Fprintf(&out, "%v %+v %#v %s %q %x %X %d %c %b\n", v, v, v, v, v, v, v, v, v, v)
		_, _ = fmt.Fprint(&out, v, fmt.Sprintln(v), fmt.Errorf("it is %v", v))
		log.New(&out, "", 0).Println(v)
		slog.New(slog.NewTextHandler(&out, nil)).Info("text", "v", v, slog.Group("in", "v", v))
		slog.New(slog.NewJSONHandler(&out, nil)).Info("json", "v", v, slog.Group("in", "v", v))
		if raw, err := json.Marshal(v); err == nil {
			out.Write(raw)
		}
		if raw, err := xml.Marshal(v); err == nil {
			out.Write(raw)
		}
		_ = gob.NewEncoder(&out).Encode(v)
	}
	if raw, err := json.Marshal(map[idpkit.Password]int{p: 1}); err == nil {
		out.Write(raw)
	}
	said := out.String()
	for _, form := range []string{secret, "geheim", fmt.Sprintf("%x", secret), fmt.Sprintf("%X", secret), "[103 101", "Z2VoZWlt"} {
		if at := strings.Index(said, form); at >= 0 {
			t.Errorf("%q is in %q", form, said[max(0, at-60):at+60])
		}
	}
	if !strings.Contains(said, "***") {
		t.Error(said)
	}
}

// The bytes that the program gave are wiped where they are, also if nobody
// answers.
func TestNothingIsLeftOfAPassword(t *testing.T) {
	asked := 0
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/challenge" {
			asked++
			panic(http.ErrAbortHandler) // it hears the password and hangs up
		}
		at := "http://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": at, "authorization_endpoint": at + "/a", "token_endpoint": at + "/t", "jwks_uri": at + "/k",
			"authorization_challenge_endpoint": at + "/oauth/challenge",
		})
	}))
	defer dead.Close()
	p, err := idpkit.New(idpkit.Settings{Issuer: dead.URL, ClientID: "a", ClientSecret: "b", Redirect: back})
	if err != nil {
		t.Fatal(err)
	}
	for _, from := range []netip.Addr{browser, {}} {
		typed := []byte("geheim")
		_, err := p.SignInHere(t.Context(), idpkit.Typing{Address: "ada", Password: idpkit.NewPassword(typed), From: from})
		want := idpkit.Unavailable
		if !from.IsValid() {
			want = idpkit.Invalid // the program has not said where they are
		}
		if kind(err) != want || strings.Contains(err.Error(), "geheim") || !bytes.Equal(typed, make([]byte, 6)) {
			t.Errorf("%v; %q is left", err, typed)
		}
	}
	if asked != 1 {
		t.Errorf("asked %d times", asked)
	}
}

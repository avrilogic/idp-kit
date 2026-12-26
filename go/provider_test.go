package idpkit

// What needs another clock or a look inside.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestSecretsAreNotPrinted(t *testing.T) {
	s := Settings{Issuer: "https://id.example", ClientID: "service", ClientSecret: "geheim", Redirect: "https://service.example/back"}
	p, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	trip := Trip{State: "geheim", Nonce: "geheim", Verifier: "geheim"}
	var out bytes.Buffer
	for _, v := range []any{s, &s, s.ClientSecret, trip, &trip, p, []Trip{trip}} {
		_, _ = fmt.Fprintf(&out, "%v %+v %#v %s %q %x %d\n", v, v, v, v, v, v, v)
		slog.New(slog.NewTextHandler(&out, nil)).Info("text", "v", v)
	}
	slog.New(slog.NewJSONHandler(&out, nil)).Info("json", "settings", s, "trip", trip)
	if said := out.String(); strings.Contains(said, "geheim") || strings.Contains(said, fmt.Sprintf("%x", "geheim")) {
		t.Error(said)
	}

	// It can be stored all the same.
	raw, _ := json.Marshal(trip)
	var again Trip
	if err := json.Unmarshal(raw, &again); err != nil || again != trip {
		t.Errorf("%s: %v", raw, err)
	}
}

func TestHost(t *testing.T) {
	for issuer, want := range map[string]string{
		"https://id.example.org": "id.example.org", "https://ID.example.org:443/one/": "id.example.org", "http://localhost:8443": "localhost:8443",
	} {
		p, err := New(Settings{Issuer: issuer, ClientID: "a", ClientSecret: "b", Redirect: "http://localhost/back"})
		if err != nil || p.Host() != want {
			t.Errorf("%s: %s, %v", issuer, p.Host(), err)
		}
	}
}

func TestOnlyGoogleMayLeaveOutTheScheme(t *testing.T) {
	if len(spellings("https://accounts.google.com")) != 2 || len(spellings("https://id.example")) != 1 {
		t.Fail()
	}
}

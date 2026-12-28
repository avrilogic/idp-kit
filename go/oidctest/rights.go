package oidctest

import (
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"code.jeanavril.com/jean/idp-kit/go/guard"
	"code.jeanavril.com/jean/idp-kit/go/rights"
)

// What the provider for tests says about rights. It takes every manifest at
// once, and gives the roles that the test gives.

const (
	manifestPath = "/permissions/manifest"
	bundlePath   = "/permissions/bundle"
)

// Says is an answer that stands in for the right one.
type Says struct {
	Status int `json:"status"`
	Body   any `json:"body"`
}

// given is what the test gave.
type given struct {
	manifest *guard.Manifest
	people   map[string][]string
	version  int64
	said     map[string]url.Values
	// bell is closed when something is different.
	bell chan struct{}
}

func newGiven() given {
	return given{people: map[string][]string{}, said: map[string]url.Values{}, bell: make(chan struct{})}
}

func (g *given) ring() {
	close(g.bell)
	g.bell = make(chan struct{})
}

// Guard gives settings of a guard that asks it.
func (p *Provider) Guard(mode guard.Mode, log *slog.Logger) guard.Settings {
	return guard.Settings{Address: p.URL, ClientID: ClientID, ClientSecret: ClientSecret, Mode: mode, Log: log}
}

// Give lets somebody in, with these roles and no others from now on.
func (p *Provider) Give(sub string, roles ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.given.people[sub] = roles
	p.given.version++
	p.given.ring()
}

// Take lets somebody in no more.
func (p *Provider) Take(sub string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.given.people, sub)
	p.given.version++
	p.given.ring()
}

// Said is what a program sent last to "/permissions/manifest",
// "/permissions/bundle", "/par", "/oauth/challenge" or "/oauth/password". For
// "/authorize" it is the request, pushed or not.
func (p *Provider) Said(path string) url.Values {
	p.mu.Lock()
	defer p.mu.Unlock()
	return maps.Clone(p.given.said[path])
}

type reply struct {
	status int
	body   any
	header map[string]string
}

// wrong is what goes wrong before anybody looks at the question. Known: the
// program has proved already who it is.
func (p *Provider) wrong(r *http.Request, says *Says, known bool) *reply {
	switch {
	case p.switches.Down:
		return &reply{status: http.StatusBadGateway}
	case says != nil:
		return &reply{status: says.Status, body: p.fill(says.Body)}
	case !known && !p.knows(r):
		return &reply{status: http.StatusUnauthorized, body: map[string]string{"error": "invalid_client"}}
	}
	return nil
}

func (p *Provider) answer(w http.ResponseWriter, r *http.Request, a reply) {
	p.mu.Lock()
	slow, silent := time.Duration(p.switches.Slow)*time.Millisecond, p.switches.Silent
	p.mu.Unlock()
	if silent {
		<-r.Context().Done()
		return
	}
	time.Sleep(slow)
	for name, value := range a.header {
		w.Header().Set(name, value)
	}
	say(w, a.status, a.body)
}

func (p *Provider) count(path string, r *http.Request) {
	_ = r.ParseForm()
	p.asked[path]++
	p.given.said[path] = r.PostForm
}

func (p *Provider) manifest(w http.ResponseWriter, r *http.Request) {
	p.answer(w, r, func() reply {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.count(manifestPath, r)
		if wrong := p.wrong(r, p.switches.ManifestSays, false); wrong != nil {
			return *wrong
		}
		text := []byte(r.PostFormValue("manifest"))
		m, err := guard.ReadManifest(text)
		if err != nil {
			return reply{status: http.StatusUnprocessableEntity, body: map[string]any{
				"errors": []any{map[string]string{"at": "", "says": err.Error()}},
			}}
		}
		var sent struct {
			Version int64 `json:"version"`
		}
		must(json.Unmarshal(text, &sent))
		p.given.manifest = m
		p.given.version++
		p.given.ring()
		return reply{status: http.StatusOK, body: map[string]any{"state": "accepted", "version": sent.Version}}
	}())
}

func (p *Provider) bundle(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.count(bundlePath, r)
	p.mu.Unlock()
	have := r.PostFormValue("have")
	seconds, _ := strconv.Atoi(r.PostFormValue("wait"))
	timer := time.NewTimer(time.Duration(seconds) * time.Second)
	defer timer.Stop()
	over, known := false, false
	look := func() (*reply, chan struct{}) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if wrong := p.wrong(r, p.switches.RightsSays, known); wrong != nil || p.switches.Silent {
			if wrong == nil {
				wrong = &reply{}
			}
			return wrong, nil
		}
		if !known {
			known = true // what a program signed is good for one look
			p.machines.used = append(p.machines.used, strings.Fields(r.PostFormValue("used"))...)
			p.programs.used = append(p.programs.used, strings.Fields(r.PostFormValue("programs_used"))...)
		}
		if p.given.manifest == nil {
			return &reply{status: http.StatusNotFound, body: map[string]string{"error": "no manifest is accepted yet"}}, nil
		}
		reads, _ := strconv.Atoi(r.PostFormValue("reads"))
		bundle := p.rights(reads)
		epoch, _ := json.Marshal(bundle["epoch"])
		version, _ := json.Marshal(bundle["version"])
		at := string(epoch) + "." + string(version)
		if at != have {
			return &reply{status: http.StatusOK, body: bundle}, nil
		}
		if over {
			return &reply{status: http.StatusNoContent, header: map[string]string{"Idp-Bundle": at}}, nil
		}
		return nil, p.given.bell
	}
	for {
		found, bell := look()
		if found != nil {
			p.answer(w, r, *found)
			return
		}
		select {
		case <-bell:
		case <-timer.C:
			over = true
		case <-r.Context().Done():
			return
		}
	}
}

// rights are what the manifest says, with whom the test let in.
func (p *Provider) rights(reads int) map[string]any {
	r := p.given.manifest.Rights()
	level := map[rights.Level]string{rights.LevelRead: "read", rights.LevelChange: "change", rights.LevelManage: "manage"}
	actions, roles, things, people := map[string]any{}, map[string][]string{}, map[string][]string{}, map[string]any{}
	for name, a := range r.Actions {
		action := map[string]any{"level": level[a.Level]}
		if len(a.On) > 0 {
			action["on"] = a.On
		}
		if a.Proof != rights.Nothing {
			action["proof"] = a.Proof.String()
		}
		if a.PersonOnly {
			action["person_only"] = true
		}
		actions[name] = action
	}
	for name, all := range r.Roles {
		roles[name] = slices.Sorted(maps.Keys(all))
	}
	for name, in := range r.Things {
		things[name] = append([]string{}, in...)
	}
	for sub, all := range p.given.people {
		grants := []any{}
		for _, role := range all {
			grants = append(grants, map[string]string{"id": sub + "-" + role, "role": role})
		}
		people[sub] = grants
	}
	bundle := map[string]any{
		"format": 1, "program": ClientID, "epoch": 1, "version": p.given.version, "manifest": 1,
		"fresh": map[string]int{"manage": 900, "other": 86400}, "help": []string{"Ada"},
		"actions": actions, "things": things, "roles": roles, "everyone": append([]string{}, r.Everyone...),
		"people": people, "rules": []any{},
	}
	if reads >= 2 && !p.switches.Format1 {
		bundle["format"], bundle["keys"] = 2, p.machines.wire()
		if reads >= 3 {
			bundle["format"], bundle["audience"], bundle["programs"] = 3, p.audience(), p.programs.wire()
		}
	}
	p.change(bundle, p.switches.Rights)
	return bundle
}

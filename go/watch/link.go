package watch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	idpkit "code.jeanavril.com/jean/idp-kit/go"
	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

const (
	// wait: so long idp may, for something new.
	wait = 25 * time.Second
	// Events in one answer, and bytes of it.
	mostEvents = 100
	maxEvents  = 4 << 20
	// maxPicture: bytes; 10,000 people are under 4 MB.
	maxPicture = 16 << 20
	maxAnswer  = 1 << 20
	// apart: between two questions that brought nothing, and after many failures.
	apart       = time.Second
	apartAtMost = 30 * time.Second
	// spare: a token is not used any more so long before its end.
	spare = 30 * time.Second
	scope = "ssf.read ssf.manage"
)

// about is where idp has things (OpenID Shared Signals Framework 1.0, 7.1).
type about struct {
	Issuer  string `json:"issuer"`
	Keys    string `json:"jwks_uri"`
	Poll    string `json:"poll_endpoint"`
	Compare string `json:"comparison_endpoint"`
}

type link struct {
	*Watch
	// way is the one that is used, about and keys belong to it.
	way     *web.Way
	about   *about
	aboutAt time.Time
	keys    *web.Keys
	token   idpkit.Secret
	until   time.Time
	// ack is what idp can forget, and errs what we could not read.
	ack  []string
	errs map[string]*unread
	// compare: something is missing.
	compare bool
}

func (l *link) run(ctx context.Context) {
	failed := 0
	for ctx.Err() == nil {
		// Not connected: nobody is asked until that changes.
		way := l.ways.Wait(ctx)
		if way == nil {
			return
		}
		if way != l.way {
			l.goBy(way)
		}
		began := time.Now()
		turn, done := l.ways.While(ctx, way)
		news, why, err := l.turn(turn)
		done()
		switch {
		case ctx.Err() != nil:
			return
		case l.ways.Now() != way:
			continue
		case err != nil:
			failed++
			l.about = nil
			l.troubled(err.Error())
			l.pause(ctx, failed)
			continue
		case why != "":
			l.compare = true
			l.log.Warn("comparing sessions with idp: " + why)
			// Once is at once; again and again is a failure like any other.
			if failed++; failed > 1 {
				l.pause(ctx, failed-1)
			}
			continue
		case !l.compare:
			failed = 0
		}
		l.compare = false
		l.troubled("")
		if !news {
			sleep(ctx, apart-time.Since(began), nil)
		}
	}
}

// goBy goes by this way from now on. What another idp said counts no more, nor
// what was said to the program under another name.
func (l *link) goBy(way *web.Way) {
	l.way, l.about, l.keys, l.token, l.ack, l.errs, l.compare = way, nil, &web.Keys{}, "", nil, nil, true
	s, _ := l.kept.now()
	if s.Issuer == way.Issuer && s.Program == way.ID {
		return
	}
	if s.Program != "" {
		l.log.Warn(fmt.Sprintf("what was kept about sessions is no use: it is for %q at %q", web.Clean(s.Program), web.Clean(s.Issuer)))
	}
	l.kept.begin(way.Issuer, way.ID)
}

// troubled tells the log when something else is wrong than before, not each
// time.
func (l *link) troubled(now string) {
	l.mu.Lock()
	before := l.trouble
	l.trouble = now
	l.mu.Unlock()
	switch now {
	case before:
	case "":
		l.log.Info("idp answers about sessions")
	default:
		l.log.Warn("no news about sessions: " + now)
	}
}

// sleep ends early when ctx does, or when somebody wants a look.
func sleep(ctx context.Context, d time.Duration, look <-chan struct{}) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-look:
	case <-ctx.Done():
	}
}

// pause: 1 s, 2 s, 4 s … 30 s, and only half of that by chance: many programs
// would come back at the same moment.
func (l *link) pause(ctx context.Context, failed int) {
	most := min(apart<<(min(failed, 6)-1), apartAtMost)
	pause := time.Duration(float64(most) * (0.5 + rand.Float64()/2))
	// Somebody who waits for a sign-in makes it shorter, but does not take it
	// away.
	first := min(pause, apart)
	sleep(ctx, first, nil)
	sleep(ctx, pause-first, l.look)
}

// turn asks idp once. News: there was something. Why: the program has to compare
// next.
func (l *link) turn(ctx context.Context) (news bool, why string, err error) {
	if err := l.describe(ctx); err != nil {
		return false, "", err
	}
	due := false
	if err := l.kept.change(ctx, func(s *state) {
		s.pass(l.clock())
		due = s.due(l.clock())
	}); err != nil {
		return false, "", err
	}
	if l.changed.Swap(false) || due {
		l.compare = true
	}
	if l.compare {
		why, err = l.see(ctx)
		return true, why, err
	}
	return l.poll(ctx)
}

// describe asks where things are, once an hour.
func (l *link) describe(ctx context.Context) error {
	if l.about != nil && time.Since(l.aboutAt) < web.Kept {
		return nil
	}
	at := l.way.At + "/.well-known/ssf-configuration"
	var a about
	if err := l.get(ctx, at, &a); err != nil {
		return err
	}
	if a.Issuer != l.way.Issuer {
		return fmt.Errorf("%s names the issuer %q", at, web.Clean(a.Issuer))
	}
	for _, address := range []string{a.Keys, a.Poll, a.Compare} {
		if !l.way.Own(address) {
			return fmt.Errorf("%s does not name its own addresses for programs", at)
		}
	}
	l.about, l.aboutAt = &a, time.Now()
	return nil
}

func (l *link) get(ctx context.Context, address string, into any) error {
	ctx, cancel := context.WithTimeout(ctx, web.Patience)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	answer, err := web.Call(l.way.HTTP, r, maxAnswer)
	if err != nil {
		return err
	}
	if answer.Status != http.StatusOK {
		return fmt.Errorf("%s says %d", address, answer.Status)
	}
	if json.Unmarshal(answer.Body, into) != nil {
		return fmt.Errorf("%s says something that this kit cannot read", address)
	}
	return nil
}

// proof is the program's token, for as long as it is good.
func (l *link) proof(ctx context.Context) (idpkit.Secret, error) {
	if l.token != "" && time.Now().Before(l.until) {
		return l.token, nil
	}
	l.token = ""
	ctx, cancel := context.WithTimeout(ctx, web.Patience)
	defer cancel()
	began := time.Now()
	r, err := l.way.Post(ctx, l.way.At+"/oauth/token", url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}, true)
	if err != nil {
		return "", err
	}
	answer, err := l.way.Call(r, maxAnswer)
	if err != nil {
		return "", err
	}
	if answer.Status != http.StatusOK {
		return "", errors.New(web.Refused(answer))
	}
	s, _ := l.kept.now()
	if epoch, err := strconv.ParseInt(answer.Header.Get("Idp-Epoch"), 10, 64); err == nil && epoch < s.Epoch {
		return "", errors.New(s.older(epoch, 0).Trouble)
	}
	var said struct {
		Token string `json:"access_token"`
		Lasts int64  `json:"expires_in"`
	}
	if json.Unmarshal(answer.Body, &said) != nil || said.Token == "" {
		return "", errors.New("idp gives no token")
	}
	l.token, l.until = idpkit.Secret(said.Token), began.Add(time.Duration(min(said.Lasts, 24*60*60))*time.Second-spare)
	return l.token, nil
}

// ask sends something with the token, and once more with a new one if idp does
// not know it any more.
func (l *link) ask(ctx context.Context, address string, what any, patience time.Duration, most int64) (web.Answer, error) {
	body, err := json.Marshal(what)
	if err != nil {
		return web.Answer{}, err
	}
	for again := false; ; again = true {
		token, err := l.proof(ctx)
		if err != nil {
			return web.Answer{}, err
		}
		answer, err := func() (web.Answer, error) {
			ctx, cancel := context.WithTimeout(ctx, patience)
			defer cancel()
			r, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
			if err != nil {
				return web.Answer{}, err
			}
			r.Header.Set("Authorization", "Bearer "+string(token))
			r.Header.Set("Content-Type", "application/json")
			return web.Call(l.way.HTTP, r, most)
		}()
		if err != nil || answer.Status != http.StatusUnauthorized || again {
			return answer, err
		}
		l.token = ""
	}
}

type asks struct {
	Most int                `json:"maxEvents"`
	Now  bool               `json:"returnImmediately"`
	Ack  []string           `json:"ack,omitempty"`
	Errs map[string]*unread `json:"setErrs,omitempty"`
}

func (l *link) question() (question, state) {
	s, _ := l.kept.now()
	return question{At: l.clock(), Stream: s.Stream, Number: s.Number}, s
}

// poll waits for events and takes them.
func (l *link) poll(ctx context.Context) (news bool, why string, err error) {
	q, _ := l.question()
	waits, stop := context.WithCancel(ctx)
	asked := make(chan bool, 1)
	go func() {
		select {
		case <-l.asks:
			asked <- true
			stop()
		case <-waits.Done():
			asked <- false
		}
	}()
	answer, err := l.ask(waits, l.about.Poll, asks{Most: mostEvents, Ack: l.ack, Errs: l.errs}, wait+web.Patience, maxEvents)
	stop()
	switch {
	case <-asked && err != nil:
		return true, "", nil // idp keeps what is not acknowledged
	case err != nil:
		return false, "", err
	case answer.Status == http.StatusNotFound:
		return false, "idp has no events for this program", nil
	case answer.Status != http.StatusOK:
		return false, "", errors.New(web.Refused(answer))
	}
	l.ack, l.errs = nil, nil
	var said struct {
		Sets map[string]string `json:"sets"`
		More bool              `json:"moreAvailable"`
	}
	var h heard
	if json.Unmarshal(answer.Body, &said) != nil || !at(answer.Header.Get("Idp-Events"), &h) {
		return false, "", errors.New("idp answers something that this kit cannot read")
	}
	h.More = said.More
	errs := map[string]*unread{}
	for id, raw := range said.Sets {
		e, wrong, err := readEvent(raw, id, l.way.Issuer, l.way.ID, l.keysFor(ctx))
		if err != nil {
			return false, "", err
		}
		if wrong == nil {
			h.Events = append(h.Events, e)
			continue
		}
		errs[id] = wrong
		if text := fmt.Sprintf("event %s cannot be read: %s", web.Clean(id), wrong.Description); h.Wrong == "" || text < h.Wrong {
			h.Wrong = text
		}
	}
	var o outcome
	take := func() error {
		return l.kept.change(ctx, func(s *state) {
			before := s.Number
			o = s.take(q, h, l.clock())
			news = news || s.Number != before
		})
	}
	if err := take(); err != nil {
		return false, "", err
	}
	if o.Compare != "" {
		// Another process of this program may have it already.
		if err := l.kept.refresh(ctx); err != nil {
			return false, "", err
		}
		if err := take(); err != nil {
			return false, "", err
		}
	}
	if o.Trouble != "" {
		return false, "", errors.New(o.Trouble)
	}
	l.ack, l.errs = o.Ack, errs
	return news, o.Compare, nil
}

// at reads "epoch.number".
func at(text string, h *heard) bool {
	epoch, number, _ := strings.Cut(text, ".")
	var err, other error
	h.Epoch, err = strconv.ParseInt(epoch, 10, 64)
	h.Last, other = strconv.ParseInt(number, 10, 64)
	return err == nil && other == nil && h.Epoch > 0 && h.Last >= 0
}

func (l *link) keysFor(ctx context.Context) func(jose.Header) ([]jose.JSONWebKey, error) {
	return func(h jose.Header) ([]jose.JSONWebKey, error) {
		return l.keys.For(h, time.Now(), func() ([]json.RawMessage, error) {
			var set struct {
				Keys []json.RawMessage `json:"keys"`
			}
			err := l.get(ctx, l.about.Keys, &set)
			return set.Keys, err
		})
	}
}

// see compares.
func (l *link) see(ctx context.Context) (why string, err error) {
	if len(l.errs) > 0 {
		// A comparison takes everything away, and then nobody at idp would hear of
		// them.
		if _, err := l.ask(ctx, l.about.Poll, asks{Now: true, Ack: l.ack, Errs: l.errs}, web.Patience, maxEvents); err != nil {
			return "", err
		}
		l.ack, l.errs = nil, nil
	}
	said, err := l.program.says(ctx)
	if err != nil {
		return "", err
	}
	q, s := l.question()
	holds := s.holds(said)
	q.All = holds.All
	answer, err := l.ask(ctx, l.about.Compare, holds, wait+web.Patience, maxPicture)
	if err != nil {
		return "", err
	}
	if answer.Status != http.StatusOK {
		return "", errors.New(web.Refused(answer))
	}
	var p picture
	if json.Unmarshal(answer.Body, &p) != nil || p.Epoch < 1 || p.Stream == "" {
		return "", errors.New("idp answers something that this kit cannot read")
	}
	for i := range p.Sessions {
		p.Sessions[i].Acr = web.Clean(p.Sessions[i].Acr)
	}
	for i := range p.Accounts {
		p.Accounts[i].Claims = p.Accounts[i].Claims.clean()
	}
	// Whom idp does not even mention it does not know.
	for sub, one := range s.Accounts {
		if one.State == asked && !slices.ContainsFunc(p.Accounts, func(a pictured) bool { return a.Sub == sub }) {
			p.Accounts = append(p.Accounts, pictured{Sub: sub, State: unknown})
		}
	}
	var o outcome
	if err := l.kept.change(ctx, func(s *state) { o = s.see(q, p, l.clock()) }); err != nil {
		return "", err
	}
	if o.Trouble != "" {
		return "", errors.New(o.Trouble)
	}
	if o.Compare == "" {
		l.ack = nil
		l.log.Info(fmt.Sprintf("sessions are compared with idp, as of %d.%d", p.Epoch, p.Number))
	}
	return o.Compare, nil
}

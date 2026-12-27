package web

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const jwtBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// Way is that of one program to its provider: a connection, an address, a name
// and a proof.
type Way struct {
	HTTP *http.Client
	// Public: a stranger has named the provider, and only what is public is asked.
	Public bool
	// At has no slash at its end.
	At string
	ID string
	// Secret is a password that somebody carried there.
	Secret string
	// Key is the program's own, instead of a secret. What it signs counts for
	// the Issuer alone.
	Key *Key
	// Issuer is what the provider calls itself. The guard does not ask for it.
	Issuer string
	// Lost gets something when the provider does not know the program.
	Lost chan struct{}
}

// Format prints nothing that proves.
func (w *Way) Format(f fmt.State, _ rune) { _, _ = fmt.Fprintf(f, "Way(%s)", w.At) }

// Signs says whether it leads to idp's internal address, where a program that
// signs asks for everything.
func (w *Way) Signs() bool { return w.Key != nil }

// Fits says whether an address that the provider names can be used on this way.
func (w *Way) Fits(address string) bool {
	u, err := url.Parse(address)
	if err == nil && w.Public {
		return Open(u)
	}
	return err == nil && Safe(u)
}

// Own says whether a program may ask for itself at this address, which the
// provider named: with a key only on the way that it trusts.
func (w *Way) Own(address string) bool {
	return w.Fits(address) && (!w.Signs() || strings.HasPrefix(address, w.At+"/"))
}

// Typed is a field of a form with what a person has typed.
type Typed struct {
	Name string
	Text []byte
}

// Post is a form with the proof of who sends it. With basic a secret goes into
// the header; RFC 6749, 2.3.1: both parts are encoded like a form first. Nothing
// is left of what was typed once it is sent.
func (w *Way) Post(ctx context.Context, address string, form url.Values, basic bool, typed ...Typed) (*http.Request, error) {
	switch {
	case w.Signs():
		signed, err := w.Key.Assertion(w.ID, w.Issuer)
		if err != nil {
			return nil, fmt.Errorf("the program's own key does not sign: %w", err)
		}
		form.Set("client_id", w.ID)
		form.Set("client_assertion_type", jwtBearer)
		form.Set("client_assertion", signed)
	case !basic:
		form.Set("client_id", w.ID)
		form.Set("client_secret", w.Secret)
	}
	text := form.Encode()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(text))
	if err != nil {
		return nil, err
	}
	if len(typed) > 0 {
		once := newOnce(text, typed)
		// Without GetBody nothing sends it a second time by itself.
		r.Body, r.ContentLength, r.GetBody = once, int64(len(once.text)), nil
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic && !w.Signs() {
		r.SetBasicAuth(url.QueryEscape(w.ID), url.QueryEscape(w.Secret))
	}
	return r, nil
}

// once is the body of a request that can be read once. Nothing is left of it when
// it is closed, which the client does in any case, maybe while it still sends.
type once struct {
	mu   sync.Mutex
	text []byte
	sent int
}

func newOnce(form string, typed []Typed) *once {
	size := len(form)
	for _, field := range typed {
		size += len("&=") + len(field.Name) + 3*len(field.Text)
	}
	text := append(make([]byte, 0, size), form...) // it does not move while it grows
	for _, field := range typed {
		text = append(append(append(text, '&'), field.Name...), '=')
		for _, b := range field.Text {
			text = append(text, '%', hex[b>>4], hex[b&15])
		}
	}
	return &once{text: text}
}

const hex = "0123456789ABCDEF"

func (o *once) Read(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.sent == len(o.text) {
		return 0, io.EOF
	}
	n := copy(p, o.text[o.sent:])
	o.sent += n
	return n, nil
}

func (o *once) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	clear(o.text)
	o.text, o.sent = nil, 0
	return nil
}

// Call sends it and reads the answer, up to so many bytes.
func (w *Way) Call(r *http.Request, most int64) (Answer, error) {
	// Whoever forgets to look at an address before is stopped here.
	if w.Public && !Open(r.URL) {
		return Answer{}, fmt.Errorf("%s is %s", Clean(r.URL.String()), Inside)
	}
	answer, err := Call(w.HTTP, r, most)
	if err == nil && answer.Status == http.StatusUnauthorized && w.Lost != nil {
		select {
		case w.Lost <- struct{}{}:
		default: // it rings already
		}
	}
	return answer, err
}

// Ways is the way that a program goes at the moment, for whoever has to notice
// when it is another one.
type Ways struct {
	mu   sync.Mutex
	way  *Way
	bell chan struct{} // closed when it is another one
}

// NewWays begins with this one. Nil: the program is not connected.
func NewWays(way *Way) *Ways { return &Ways{way: way, bell: make(chan struct{})} }

// Fixed is the one way that settings describe, to idp's internal address.
func Fixed(address, id, secret string, pem []byte, issuer string) (*Ways, error) {
	if err := Fits("address", address); err != nil {
		return nil, err
	}
	if err := Named(id, secret); err != nil {
		return nil, err
	}
	var ca *x509.CertPool
	if len(pem) > 0 {
		var err error
		if ca, err = Authority(pem); err != nil {
			return nil, err
		}
	}
	return NewWays(&Way{HTTP: Client(ca), At: strings.TrimRight(address, "/"), ID: id, Secret: secret, Issuer: issuer}), nil
}

// Now is the way of this moment, or nil.
func (w *Ways) Now() *Way {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.way
}

// later is how much more time has passed for whoever asks idp at an address.
var later sync.Map

// Later is for tests that let hours pass: the idp for tests says it.
func Later(at string, d time.Duration) { later.Store(at, d) }

// Clock is the one on the wall, in seconds since 1970, by which whatever idp
// said on this way grows old.
func (w *Ways) Clock() int64 {
	now := time.Now()
	if way := w.Now(); way != nil {
		passed, _ := later.Load(way.At)
		more, _ := passed.(time.Duration)
		now = now.Add(more)
	}
	return now.Unix()
}

// Set changes it.
func (w *Ways) Set(way *Way) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.way != way {
		w.way = way
		close(w.bell)
		w.bell = make(chan struct{})
	}
}

// Wait is the way, as soon as there is one. Nil: ctx has ended.
func (w *Ways) Wait(ctx context.Context) *Way {
	for {
		w.mu.Lock()
		way, bell := w.way, w.bell
		w.mu.Unlock()
		if way != nil {
			return way
		}
		select {
		case <-bell:
		case <-ctx.Done():
			return nil
		}
	}
}

// While is ctx until the program goes another way than this one.
func (w *Ways) While(ctx context.Context, way *Way) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	w.mu.Lock()
	bell, same := w.bell, w.way == way
	w.mu.Unlock()
	if !same {
		cancel()
	}
	go func() {
		select {
		case <-bell:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// Authority reads the certificates of a CA. No others are believed then.
func Authority(pem []byte) (*x509.CertPool, error) {
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM(pem) {
		return nil, errors.New("ca: no certificate in PEM")
	}
	return ca, nil
}

// Refused: idp says no, and why.
func Refused(answer Answer) string {
	var w struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(answer.Body, &w) // without words there is still the status
	text := fmt.Sprintf("idp says %d", answer.Status)
	for _, part := range []string{Clean(w.Error), Clean(w.Description)} {
		if part != "" {
			text += ", " + part
		}
	}
	return text
}

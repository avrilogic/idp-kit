// Package web is how the kit talks to the provider.
package web

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Patience is for one answer.
const Patience = 10 * time.Second

// Clean makes a foreign text one short line.
func Clean(s string) string { return Line(s, 100) }

// Line makes it one of at most so many characters.
func Line(s string, most int) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
	if r := []rune(s); len(r) > most {
		s = string(r[:most])
	}
	return s
}

// Safe: https, or http on this machine. A code and the secret travel over it.
func Safe(u *url.URL) bool {
	here := slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, u.Hostname())
	return u.Host != "" && (u.Scheme == "https" || (u.Scheme == "http" && here))
}

// Fits says whether an address from the settings can be used.
func Fits(name, address string) error {
	u, err := url.Parse(address)
	switch {
	case err != nil:
		return fmt.Errorf("%s %q: %w", name, address, err)
	case !Safe(u):
		return fmt.Errorf("%s %q: needs https (http only on this machine)", name, address)
	case u.RawQuery != "" || u.Fragment != "" || u.User != nil:
		return fmt.Errorf("%s %q: without a query, a fragment or a login", name, address)
	}
	return nil
}

// Named says whether the service says who it is.
func Named(id, secret string) error {
	if id == "" {
		return errors.New("client id: missing")
	}
	if secret == "" {
		return errors.New("client secret: missing")
	}
	return nil
}

// dialer has two seconds for each of two addresses: it shares its time among
// those of a name. idp's internal one has two while there are two instances, and
// one that is silent must not take all the time that the other needs.
var dialer = &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}

func transport(trust *tls.Config) *http.Transport {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment, DialContext: dialer.DialContext, TLSClientConfig: trust,
		ForceAttemptHTTP2: true, MaxIdleConns: 100, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: Patience,
	}
}

// usual is for everybody who believes the CAs of the system.
var usual = sync.OnceValue(func() *http.Transport { return transport(nil) })

// Client follows no redirects: one would carry the secret somewhere else. With
// certificates of a CA, no others are believed.
func Client(ca *x509.CertPool) *http.Client {
	if ca == nil {
		return over(usual())
	}
	return over(transport(&tls.Config{RootCAs: ca}))
}

// Blind does not check who answers, and keeps no connection.
func Blind() *http.Client {
	t := transport(&tls.Config{InsecureSkipVerify: true})
	t.DisableKeepAlives = true
	return over(t)
}

func over(t *http.Transport) *http.Client {
	return &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Answer is what came back.
type Answer struct {
	Status int
	Header http.Header
	Body   []byte
}

// Call sends it and reads the answer, up to so many bytes.
func Call(client *http.Client, r *http.Request, most int64) (Answer, error) {
	r.Header.Set("Accept", "application/json")
	r.Header.Set("User-Agent", "idp-kit")
	res, err := client.Do(r)
	if err != nil {
		return Answer{}, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, most+1))
	if err != nil {
		return Answer{}, err
	}
	if int64(len(body)) > most {
		return Answer{}, fmt.Errorf("%s: the answer is too long", r.URL)
	}
	return Answer{res.StatusCode, res.Header, body}, nil
}

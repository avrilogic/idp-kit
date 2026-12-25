// Package web is how the kit talks to the provider.
package web

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Patience is for one answer.
const Patience = 10 * time.Second

// Clean makes a foreign text one short line.
func Clean(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
	if r := []rune(s); len(r) > 100 {
		s = string(r[:100])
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

// Client follows no redirects: one would carry the secret somewhere else. With
// certificates of a CA, no others are believed.
func Client(ca *x509.CertPool) *http.Client {
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if ca != nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{RootCAs: ca}
		client.Transport = transport
	}
	return client
}

// Prove puts name and secret into the header. RFC 6749, 2.3.1: both parts are
// encoded like a form first.
func Prove(r *http.Request, id, secret string) {
	r.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret))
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

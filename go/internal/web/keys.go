package web

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	// Kept: how long addresses and keys of a provider are.
	Kept = time.Hour
	// A key we do not know fetches the keys anew, but not more often than this.
	keysApart = 30 * time.Second
)

// Algorithms has no HMAC: what is signed so would be checked with our own
// secret, so it proves nothing about who made it.
var Algorithms = []jose.SignatureAlgorithm{
	jose.ES256, jose.ES384, jose.EdDSA,
	jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512,
}

// Keys are those that a provider has published, kept for a while.
type Keys struct {
	mu   sync.Mutex
	list []jose.JSONWebKey
	at   time.Time
}

// For are the keys that may have signed something with this header. fetch gets
// the list from the provider.
func (k *Keys) For(h jose.Header, now time.Time, fetch func() ([]json.RawMessage, error)) ([]jose.JSONWebKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	fit := k.fitting(h)
	// An old list may hold a key that the provider has withdrawn.
	enough := Kept
	if len(fit) == 0 {
		enough = keysApart
	}
	if !k.at.IsZero() && now.Sub(k.at) < enough {
		return fit, nil
	}
	set, err := fetch()
	if err != nil {
		return nil, err
	}
	k.list, k.at = nil, now
	for _, raw := range set {
		// One that this library cannot read is skipped: there may be others.
		var one jose.JSONWebKey
		if json.Unmarshal(raw, &one) == nil {
			k.list = append(k.list, one)
		}
	}
	return k.fitting(h), nil
}

func (k *Keys) fitting(h jose.Header) []jose.JSONWebKey {
	var fit []jose.JSONWebKey
	for _, one := range k.list {
		if one.Use != "enc" && one.IsPublic() && (h.KeyID == "" || one.KeyID == h.KeyID) && (one.Algorithm == "" || one.Algorithm == h.Algorithm) {
			fit = append(fit, one)
		}
	}
	return fit
}

// Verified is what stands in it, if one of these keys has signed it.
func Verified(signed *jose.JSONWebSignature, keys []jose.JSONWebKey) ([]byte, bool) {
	for _, k := range keys {
		if payload, err := signed.Verify(k); err == nil {
			return payload, true
		}
	}
	return nil, false
}

// Typ is what kind of thing the header says it is.
func Typ(h jose.Header) string {
	typ, _ := h.ExtraHeaders[jose.HeaderType].(string)
	return typ
}

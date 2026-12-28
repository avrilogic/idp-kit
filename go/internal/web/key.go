package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// length: so long idp may take to read what is signed, in seconds. Clocks
// differ, too.
const length = 120

// What a program signs for another one says that it is this, so that nobody takes
// it for what it signs for idp, or the other way round.
const (
	ForPrograms = "idp-program+jwt"
	// ForProgramsLength: so long it is good, in seconds.
	ForProgramsLength = 60
)

// Random is a text that nobody guesses.
func Random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

// Key is a program's own. It makes it itself, and nobody else ever sees it.
type Key struct {
	text    string // PKCS #8, in base64
	private *ecdsa.PrivateKey
}

// Format prints nothing of it.
func (*Key) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("Key(***)")) }

// NewKey makes one.
func NewKey() (*Key, error) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("a key cannot be made here: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, fmt.Errorf("a key cannot be made here: %w", err)
	}
	return &Key{base64.RawURLEncoding.EncodeToString(der), private}, nil
}

// ReadKey takes one out of the program's store.
func ReadKey(text string) (*Key, error) {
	wrong := errors.New("the program's own key cannot be read")
	der, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return nil, wrong
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, wrong
	}
	private, ok := key.(*ecdsa.PrivateKey)
	if !ok || private.Curve != elliptic.P256() {
		return nil, wrong
	}
	return &Key{text, private}, nil
}

// Text is for the program's store, and for nothing else.
func (k *Key) Text() string { return k.text }

// Public is what idp knows a program by.
func (k *Key) Public() jose.JSONWebKey { return jose.JSONWebKey{Key: k.private.Public()} }

func (k *Key) sign(o *jose.SignerOptions, claims map[string]any) (string, error) {
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: k.private}, o)
	if err != nil {
		return "", err
	}
	signed, err := signer.Sign(body)
	if err != nil {
		return "", err
	}
	return signed.CompactSerialize()
}

// Assertion says who calls (RFC 7523). It is good for one call.
func (k *Key) Assertion(id, issuer string) (string, error) {
	now := time.Now().Unix()
	return k.sign((&jose.SignerOptions{}).WithType("JWT"), map[string]any{
		"iss": id, "sub": id, "aud": issuer, "iat": now, "exp": now + length, "jti": Random(),
	})
}

// ForProgram says to another program who calls. It is good for one call.
func (k *Key) ForProgram(id, audience string) (string, error) {
	now := time.Now().Unix()
	return k.sign((&jose.SignerOptions{}).WithType(ForPrograms), map[string]any{
		"iss": id, "sub": id, "aud": audience, "iat": now, "exp": now + ForProgramsLength, "jti": Random(),
	})
}

// Proof says that whoever sends this request holds the key (RFC 9449, 4.2).
func (k *Key) Proof(address string) (string, error) {
	return k.sign((&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt"), map[string]any{
		"htm": "POST", "htu": address, "iat": time.Now().Unix(), "jti": Random(),
	})
}

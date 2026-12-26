package watch

import (
	"slices"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/json" // minds the case of names

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

// What an event is worth (RFC 8417, and the contract).

const types = "https://schemas.openid.net/secevent/"

var known = map[string]string{
	types + "caep/event-type/" + established: established,
	types + "caep/event-type/" + revoked:     revoked,
	types + "caep/event-type/" + changed:     changed,
	types + "risc/event-type/" + disabled:    disabled,
	types + "risc/event-type/" + enabled:     enabled,
	types + "risc/event-type/" + purged:      purged,
}

// unread is why an event cannot be read, as idp wants to hear it (RFC 8935,
// 2.4).
type unread struct {
	Err         string `json:"err"`
	Description string `json:"description"`
}

type name struct {
	Format string `json:"format"`
	Iss    string `json:"iss"`
	Sub    string `json:"sub"`
	ID     string `json:"id"`
}

// readEvent checks what idp sent under this name. The error: the keys cannot be
// had at the moment, which says nothing about the event.
func readEvent(raw, id, issuer, program string, keysFor func(jose.Header) ([]jose.JSONWebKey, error)) (event, *unread, error) {
	refuse := func(err, why string) (event, *unread, error) { return event{}, &unread{err, why}, nil }
	invalid := func(why string) (event, *unread, error) { return refuse("invalid_request", why) }

	signed, err := jose.ParseSigned(raw, web.Algorithms)
	if err != nil || len(signed.Signatures) != 1 {
		return invalid("it is no signed token")
	}
	header := signed.Signatures[0].Protected
	// Whoever signs both may use one key for both.
	if web.Typ(header) != "secevent+jwt" {
		return invalid("it does not say that it is an event")
	}
	keys, err := keysFor(header)
	if err != nil {
		return event{}, nil, err
	}
	payload, good := web.Verified(signed, keys)
	if !good {
		return refuse("invalid_key", "signed with none of idp's keys for events")
	}
	var c struct {
		Iss     string `json:"iss"`
		Aud     any    `json:"aud"`
		Jti     string `json:"jti"`
		Number  int64  `json:"idp_number"`
		Txn     string `json:"txn"`
		Subject struct {
			name
			User    name `json:"user"`
			Session name `json:"session"`
		} `json:"sub_id"`
		Events map[string]json.RawMessage `json:"events"`
	}
	if json.Unmarshal(payload, &c) != nil {
		return invalid("something in it is of another kind")
	}
	audience, many := c.Aud.([]any)
	if !many {
		audience = []any{c.Aud}
	}
	switch {
	case c.Iss != issuer:
		return refuse("invalid_issuer", "made by somebody else")
	case !slices.Contains(audience, any(program)):
		return refuse("invalid_audience", "made for another program")
	case c.Jti != id:
		return invalid("it has another name inside")
	case c.Number < 1:
		return invalid("it has no number")
	case len(c.Events) != 1:
		return invalid("it does not tell of one thing")
	}
	e := event{ID: id, Number: c.Number, Txn: c.Txn}
	var detail json.RawMessage
	for address, content := range c.Events {
		e.Type, detail = known[address], content
	}
	if e.Type == "" {
		return e, nil, nil
	}
	who, session := c.Subject.name, c.Subject.Session
	if who.Format == "complex" {
		who = c.Subject.User
	}
	if who.Format != "iss_sub" || who.Iss != issuer || who.Sub == "" {
		return invalid("it does not say of whom")
	}
	e.Sub = who.Sub
	if e.Type == established || e.Type == revoked {
		if session.Format != "opaque" || session.ID == "" {
			return invalid("it does not say of which session")
		}
		e.Sid = session.ID
	}
	var more struct {
		Acr    string  `json:"acr"`
		Claims *Claims `json:"claims"`
	}
	if json.Unmarshal(detail, &more) != nil || (e.Type == changed && more.Claims == nil) {
		return invalid("something in it is of another kind")
	}
	e.Acr, e.Claims = web.Clean(more.Acr), more.Claims.clean()
	return e, nil, nil
}

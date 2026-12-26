package guard

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
	"code.jeanavril.com/jean/idp-kit/go/rights"
)

const wellKnown = "/.well-known/oauth-protected-resource"

// Resource is a program with MCP as an app finds it (RFC 9728): the app comes
// without a key, reads in the 401 where this stands and here where idp is, and
// its owner connects it there.
type Resource struct {
	path, at string
	json     []byte
}

// NewResource describes the MCP endpoint at this address. By its host idp knows
// the program: it is the one of the address for the way back from signing in.
// Issuer is idp's, as in [idpkit.Provider.Issuer].
func NewResource(address, issuer string) (*Resource, error) {
	for _, wrong := range []error{web.Fits("resource", address), web.Fits("issuer", issuer)} {
		if wrong != nil {
			return nil, wrong
		}
	}
	u, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	path := wellKnown
	if u.Path != "/" {
		path += u.EscapedPath()
	}
	var text bytes.Buffer
	to := json.NewEncoder(&text)
	to.SetEscapeHTML(false)
	err = to.Encode(struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
		Scopes   []string `json:"scopes_supported"`
		Methods  []string `json:"bearer_methods_supported"`
	}{address, []string{strings.TrimRight(issuer, "/") + "/agents"}, []string{"read", "change"}, []string{"header"}})
	if err != nil {
		return nil, err
	}
	return &Resource{path: path, at: u.Scheme + "://" + u.Host + path, json: bytes.TrimSpace(text.Bytes())}, nil
}

// Path is where [Resource.JSON] has to be answered, to everybody.
func (r *Resource) Path() string { return r.path }

// JSON is the answer there, application/json.
func (r *Resource) JSON() []byte { return bytes.Clone(r.json) }

// Challenge is the header WWW-Authenticate of a 401. Refused is nil if nothing
// was brought at all, resource if the program has no MCP.
func Challenge(refused *KeyRefused, resource *Resource) string {
	wrong, scope := "", ""
	if refused != nil {
		wrong = "invalid_token"
	}
	if resource != nil {
		scope = "read" // to begin with; the owner chooses at idp
	}
	return bearer(wrong, resource, scope)
}

// Challenge is the header WWW-Authenticate of the 403 to a [Machine] whose key was
// not made for it: an app can ask its owner for more. Empty: more would not help.
// Resource is nil if the program has no MCP.
func (d Decision) Challenge(resource *Resource) string {
	if !d.machine || d.Answer.No != rights.NotInKey {
		return ""
	}
	return bearer("insufficient_scope", resource, d.scope)
}

func bearer(wrong string, resource *Resource, scope string) string {
	var parts []string
	if wrong != "" {
		parts = append(parts, `error="`+wrong+`"`)
	}
	if resource != nil {
		parts = append(parts, `resource_metadata="`+resource.at+`"`)
	}
	if scope != "" {
		parts = append(parts, `scope="`+scope+`"`)
	}
	return strings.TrimSpace("Bearer " + strings.Join(parts, ", "))
}

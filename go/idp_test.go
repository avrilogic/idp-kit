package idpkit_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	idpkit "code.jeanavril.com/jean/idp-kit/go"
	"code.jeanavril.com/jean/idp-kit/go/guard"
	"code.jeanavril.com/jean/idp-kit/go/oidctest"
	"code.jeanavril.com/jean/idp-kit/go/rights"
)

// A program that connects itself. The cases of cases/pairing.json are those of
// the Rust crate as well.

const register = "/oauth/register"

var manifest = []byte(`{
	"manifest": 1, "software": "field_notes", "version": 1, "title": "Field Notes",
	"actions": { "page.edit": { "title": "Write pages", "level": "change" } },
	"roles": { "editor": { "title": "Editor", "actions": ["page.edit"] } }
}`)

var quiet = slog.New(slog.DiscardHandler)

// memory is the store of a program. It remembers what stood there before.
type memory struct {
	mu  sync.Mutex
	all [][]byte
}

func (m *memory) Load(context.Context) ([]byte, error) { return m.last(), nil }

func (m *memory) Swap(_ context.Context, before, after []byte) (bool, error) {
	// Two that start at once both look before one of them writes.
	runtime.Gosched()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.all) == 0 && before != nil || len(m.all) > 0 && !bytes.Equal(before, m.all[len(m.all)-1]) {
		return false, nil
	}
	m.all = append(m.all, after)
	return true, nil
}

func (m *memory) Save(_ context.Context, text []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.all = append(m.all, text)
	return nil
}

func (m *memory) last() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.all) == 0 {
		return nil
	}
	return m.all[len(m.all)-1]
}

func (m *memory) holds(text string) bool { return bytes.Contains(m.last(), []byte(text)) }

func about() idpkit.About {
	return idpkit.About{
		Redirect: back, AfterLogout: "http://localhost/", Software: "field_notes", Version: "1.4.0",
		Accounts: []idpkit.Accounts{idpkit.Link, idpkit.ChangeHere},
	}
}

// open opens the connection of a program. The function closes it before the test
// ends.
func open(t *testing.T, line string, about idpkit.About, store *memory) (*idpkit.Idp, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	i, err := idpkit.Open(ctx, line, about, store, quiet)
	if err != nil {
		t.Fatal(err)
	}
	return i, cancel
}

func provider(t *testing.T) *oidctest.Provider {
	t.Helper()
	there := oidctest.New()
	t.Cleanup(there.Close)
	return there
}

// until waits until it stands like this.
func until(t *testing.T, i *idpkit.Idp, good func(idpkit.State) bool) idpkit.State {
	t.Helper()
	for range 200 {
		if s := i.State(); good(s) {
			return s
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("it stays %+v", i.State())
	panic("not here")
}

func is(status idpkit.Status) func(idpkit.State) bool {
	return func(s idpkit.State) bool { return s.Status == status }
}

func connect(t *testing.T, i *idpkit.Idp, line string) idpkit.State {
	t.Helper()
	s, err := i.Connect(t.Context(), line)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func signIn(t *testing.T, there *oidctest.Provider, i *idpkit.Idp) string {
	t.Helper()
	p := i.Provider()
	if p == nil {
		t.Fatalf("not connected: %+v", i.State())
	}
	address, trip, err := p.Begin(t.Context(), idpkit.SignIn)
	if err != nil {
		t.Fatal(err)
	}
	if who, err := p.Finish(t.Context(), trip, there.Visit(address)); err != nil || who.Subject != "sub-1" {
		t.Fatalf("%+v, %v", who, err)
	}
	return address
}

var fine = idpkit.State{Status: idpkit.Connected, ClientID: oidctest.ClientID}

func TestPairing(t *testing.T) {
	for _, c := range cases[struct {
		Name       string
		Used, Bare bool
		Switches   oidctest.Switches
		Want       string
		Reason     string
	}](t, "pairing") {
		there := provider(t)
		line := there.Line()
		if c.Bare {
			line = line[:strings.Index(line, "#")+1]
		}
		if c.Used {
			i, _ := open(t, line, about(), &memory{})
			until(t, i, is(idpkit.Connected))
		}
		there.Set(c.Switches)
		store := &memory{}
		i, stop := open(t, "", about(), store)
		if i.State().Status != idpkit.Off {
			t.Errorf("%s: %+v", c.Name, i.State())
		}
		s := connect(t, i, line)
		got, reason := string(s.Status), s.Reason
		switch s.Status {
		case idpkit.Connected:
			reason = s.ClientID
		case idpkit.Asking:
			reason = s.Code
		case idpkit.Trouble:
			got = string(s.Why)
		}
		if got != c.Want || reason != c.Reason {
			t.Errorf("%s: %s, %s; want %s, %s", c.Name, got, reason, c.Want, c.Reason)
		}
		// Only what may still work is tried again.
		if store.holds(`"next"`) != (c.Want == "connecting" || c.Want == "asking") {
			t.Errorf("%s: %s", c.Name, store.last())
		}
		stop()
	}
}

func TestOneLineAndNothingElse(t *testing.T) {
	there := provider(t)
	there.Give("sub-1", "editor")
	line, store := there.Line(), &memory{}
	i, stop := open(t, line, about(), store)
	// The guard is there from the beginning, and works when idp does.
	g, err := guard.With(t.Context(), i, manifest, guard.Idp, quiet, &memory{})
	if err != nil {
		t.Fatal(err)
	}
	until(t, i, is(idpkit.Connected))

	said := there.Registration()
	if said["software_id"] != "field_notes" || !reflect.DeepEqual(said["idp_accounts"], []any{"link", "change_here"}) {
		t.Errorf("%v", said)
	}
	address, _ := url.Parse(signIn(t, there, i))
	if q := address.Query(); len(q) != 2 || !q.Has("client_id") || !q.Has("request_uri") {
		t.Errorf("the browser knows more: %v", q)
	}

	ada := guard.Account{ID: "7", Sub: "sub-1"}
	may := func() bool { return g.Check(ada, "page.edit", nil, rights.Now{}).ForPerson() == nil }
	for range 100 {
		if may() {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !may() {
		t.Errorf("%+v", g.Standing())
	}

	// Started again, with the line that is used up: what was kept counts, and idp
	// is not asked.
	stop()
	if store.holds("idpp_") {
		t.Errorf("%s", store.last())
	}
	before := there.Asked(register)
	i, _ = open(t, line, about(), store)
	if i.State() != fine {
		t.Errorf("%+v", i.State())
	}
	signIn(t, there, i)
	asked(t, there, register, before)
	// The same line pasted once more changes nothing.
	text := store.last()
	if s := connect(t, i, line); s != fine || !bytes.Equal(text, store.last()) {
		t.Errorf("%+v, %s", s, store.last())
	}
}

func TestAskingWithoutAPairingKey(t *testing.T) {
	there := provider(t)
	there.Set(oidctest.Switches{MayAsk: true})
	line := there.Line()
	line = line[:strings.Index(line, "#")+1]
	store := &memory{}
	i, stop := open(t, line, about(), store)
	s := until(t, i, is(idpkit.Asking))
	if s.Code != oidctest.Code || !strings.HasSuffix(s.Link, "/admin/connect?code="+oidctest.Code) || i.Provider() != nil {
		t.Errorf("%+v", s)
	}

	// Started again, or pasted once more: it is the same program that asks.
	key := there.Registration()["jwks"]
	stop()
	i, stop = open(t, line, about(), store)
	until(t, i, is(idpkit.Asking))
	connect(t, i, line)
	if !reflect.DeepEqual(there.Registration()["jwks"], key) {
		t.Error("another key")
	}

	// After a no it does not ask by itself, not even when it is started again.
	there.Decline()
	if s := until(t, i, is(idpkit.Trouble)); s.Why != idpkit.Declined {
		t.Errorf("%+v", s)
	}
	stop()
	before := there.Asked(register)
	i, _ = open(t, line, about(), store)
	if s := i.State(); s.Why != idpkit.Declined {
		t.Errorf("%+v", s)
	}
	time.Sleep(300 * time.Millisecond)
	asked(t, there, register, before)

	// Somebody pastes the line and so begins anew.
	if s := connect(t, i, line); s.Status != idpkit.Asking || reflect.DeepEqual(there.Registration()["jwks"], key) {
		t.Errorf("%+v", s)
	}
	there.Approve()
	until(t, i, is(idpkit.Connected))
	signIn(t, there, i)
	if store.holds("declined") || store.holds(`"next"`) || i.Provider().Issuer() != there.URL {
		t.Errorf("%s, %s", store.last(), i.Provider().Issuer())
	}
}

func TestPace(t *testing.T) {
	for _, c := range []struct{ every, waited, want time.Duration }{
		{0, time.Hour, 0},
		{5 * time.Second, 0, 5 * time.Second},
		{5 * time.Second, 10 * time.Minute, 5 * time.Second},
		{5 * time.Second, 11 * time.Minute, time.Minute},
	} {
		if got := idpkit.Pace(c.every, c.waited); got != c.want {
			t.Errorf("%v after %v: %v", c.every, c.waited, got)
		}
	}
}

func TestALostAnswerAndEveryPlaceToStop(t *testing.T) {
	there := provider(t)
	there.Set(oidctest.Switches{AnswerLost: true})
	line, store := there.Line(), &memory{}
	i, stop := open(t, line, about(), store)
	until(t, i, func(s idpkit.State) bool { return s.Status == idpkit.Connecting && s.Reason != "" })
	if i.Provider() != nil {
		t.Error("a provider without a connection")
	}
	there.Set(oidctest.Switches{})
	until(t, i, is(idpkit.Connected))
	stop()

	// Whatever stood in the store when it was stopped: it goes on from there.
	if len(store.all) != 2 {
		t.Fatalf("%d texts; the key before anything is sent, and the end", len(store.all))
	}
	for _, text := range store.all {
		i, _ := open(t, line, about(), &memory{all: [][]byte{text}})
		until(t, i, is(idpkit.Connected))
		signIn(t, there, i)
	}
}

func TestTwoThatStartAtOnceAreOneProgram(t *testing.T) {
	there := provider(t)
	line, store := there.Line(), &memory{}
	var both [2]*idpkit.Idp
	var wait sync.WaitGroup
	for n := range both {
		wait.Go(func() { both[n], _ = open(t, line, about(), store) })
	}
	wait.Wait()
	for _, i := range both {
		until(t, i, is(idpkit.Connected))
		signIn(t, there, i)
	}
}

func TestRemovedAndConnectedAnew(t *testing.T) {
	there := provider(t)
	line, store := there.Line(), &memory{}
	i, _ := open(t, line, about(), store)
	until(t, i, is(idpkit.Connected))
	there.Forget()
	if _, _, err := i.Provider().Begin(t.Context(), idpkit.SignIn); kind(err) != idpkit.Unavailable {
		t.Errorf("%v", err)
	}
	if s := until(t, i, is(idpkit.Trouble)); s.Why != idpkit.Unknown || i.Provider() != nil {
		t.Errorf("%+v", s)
	}

	// Not by the old line, and not by itself; by a new one, with a new key.
	if s := connect(t, i, line); s.Why != idpkit.Refused {
		t.Errorf("%+v", s)
	}
	key := there.Registration()["jwks"]
	again := there.Line()
	if s := connect(t, i, again); s != fine || reflect.DeepEqual(there.Registration()["jwks"], key) {
		t.Errorf("%+v", s)
	}
	signIn(t, there, i)

	// A new key in the environment counts as well; an old connection goes on while
	// it does not work.
	text := store.last()
	i, _ = open(t, again+"x", about(), store)
	if i.State() != fine {
		t.Errorf("%+v", i.State())
	}
	time.Sleep(300 * time.Millisecond)
	signIn(t, there, i)
	if !bytes.Equal(text, store.last()) {
		t.Errorf("%s", store.last())
	}
}

func TestACopyIsNotTheOriginal(t *testing.T) {
	there := provider(t)
	store := &memory{}
	i, stop := open(t, there.Line(), about(), store)
	until(t, i, is(idpkit.Connected))
	stop()
	elsewhere := about()
	elsewhere.Redirect = "https://test.example.org/back"
	copied := &memory{all: [][]byte{store.last()}}
	i, stop = open(t, "", elsewhere, copied)
	if _, err := guard.With(t.Context(), i, manifest, guard.Idp, quiet, &memory{}); err != nil {
		t.Fatal(err)
	}
	if i.Provider() != nil {
		t.Error("it signs people in, at first")
	}
	if _, err := i.ProofFor("field-notes"); err == nil {
		t.Error("it signs for programs, at first")
	}
	const reason = "idp knows this program at http://localhost, not at https://test.example.org: this one is a copy, or it has moved"
	if s := until(t, i, is(idpkit.Trouble)); s.Why != idpkit.Elsewhere || s.Reason != reason || i.Provider() != nil {
		t.Errorf("%+v", s)
	}
	if _, err := i.ProofFor("field-notes"); err == nil || err.Error() != "not connected with idp: "+reason {
		t.Error(err)
	}
	time.Sleep(200 * time.Millisecond)
	asked(t, there, "/permissions/manifest", 0)
	stop()

	// It has moved, and an administrator says so at idp.
	there.MoveProgram(elsewhere.Redirect)
	i, _ = open(t, "", elsewhere, copied)
	until(t, i, is(idpkit.Connected))
}

// It says to another program who it is, and idp is not asked for it.
func TestAProofForAnotherProgram(t *testing.T) {
	there := provider(t)
	i, _ := open(t, "", about(), &memory{})
	refused := func(id string) string {
		t.Helper()
		proof, err := i.ProofFor(id)
		if err == nil || proof != "" {
			t.Fatalf("%q: it signs", id)
		}
		return err.Error()
	}
	if why := refused(oidctest.ClientID); why != "not connected with idp: there is no key that idp knows" {
		t.Error(why)
	}
	connect(t, i, there.Line())
	for _, id := range []string{"", "field notes", "a/b", "https://evil.example"} {
		if why := refused(id); !strings.HasSuffix(why, ": this is no id") {
			t.Error(why)
		}
	}

	// The other side is the same kit. idp says what the key of this one is.
	key := there.Registration()["jwks"].(map[string]any)["keys"].([]any)[0]
	there.Set(oidctest.Switches{Rights: map[string]any{"programs": map[string]any{oidctest.ClientID: map[string]any{
		"name": "Digest", "keys": []any{key}, "roles": []any{map[string]any{"id": "g1", "role": "editor"}},
	}}}})
	g, err := guard.With(t.Context(), i, manifest, guard.Idp, quiet, &memory{})
	if err != nil {
		t.Fatal(err)
	}
	g.TakesPrograms()
	proofFor := func(id string) string { return string(must(i.ProofFor(id))) }
	good := proofFor(oidctest.ClientID)
	if said := fmt.Sprintf("%v %+v %#v", idpkit.Secret(good), idpkit.Secret(good), idpkit.Secret(good)); strings.Contains(said, good) {
		t.Error("it is printed")
	}
	who, no := g.Caller(t.Context(), good)
	if no != nil || who.Program == nil || who.Program.By() != "Digest (program)" || !g.CheckProgram(who.Program, "page.edit", nil, rights.Now{}).Yes() {
		t.Fatalf("%+v %v", who, no)
	}

	// idp is away, and each call has a proof of its own.
	there.Set(oidctest.Switches{Down: true})
	next := proofFor(oidctest.ClientID)
	if _, no := g.Caller(t.Context(), next); no != nil || next == good {
		t.Error(no)
	}
	if _, no := g.Caller(t.Context(), proofFor("wiki")); no == nil || !strings.HasSuffix(no.Reason, "/programs/wiki, not for this program") {
		t.Error(no)
	}

	// idp does not take it for what the program signs for idp.
	there.Set(oidctest.Switches{})
	res := must(http.PostForm(there.URL+"/token", url.Values{
		"client_id": {oidctest.ClientID}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion": {strings.TrimPrefix(proofFor(oidctest.ClientID), "Bearer ")},
	}))
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Error(res.Status)
	}

	// idp knows it no more, and so nobody is told that it does.
	there.Forget()
	_, _, _ = i.Provider().Begin(t.Context(), idpkit.SignIn)
	until(t, i, is(idpkit.Trouble))
	if why := refused(oidctest.ClientID); !strings.HasPrefix(why, "not connected with idp: ") {
		t.Error(why)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// tlsBefore stands in front of the provider and ends TLS, like idp at its
// internal address. It returns its port, and the certificate of its CA.
func tlsBefore(t *testing.T, there *oidctest.Provider, name string) (port int, ca []byte, print string) {
	t.Helper()
	caKey, key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)), must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	own := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{name}, NotAfter: time.Now().Add(time.Hour)}
	rootDER := must(x509.CreateCertificate(rand.Reader, root, root, caKey.Public(), caKey))
	ownDER := must(x509.CreateCertificate(rand.Reader, own, root, key.Public(), caKey))
	listener := must(tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{ownDER}, PrivateKey: key}},
	}))
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			from, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = from.Close() }()
				to, err := net.Dial("tcp", there.Listener.Addr().String())
				if err != nil {
					return
				}
				defer func() { _ = to.Close() }()
				go func() { _, _ = io.Copy(to, from) }()
				_, _ = io.Copy(from, to)
			}()
		}
	}()
	sum := sha256.Sum256(rootDER)
	ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	return listener.Addr().(*net.TCPAddr).Port, ca, base64.RawURLEncoding.EncodeToString(sum[:])
}

// T46: whoever is not the idp of the line hears nothing.
func TestTheRightIdpAndNoOther(t *testing.T) {
	there := provider(t)
	_, key, _ := strings.Cut(there.Line(), "key=")
	port, ca, print := tlsBefore(t, there, "localhost")
	other, otherCA, otherPrint := tlsBefore(t, there, "somebody.else")
	there.Behind("https://id.test", fmt.Sprintf("https://localhost:%d", port))
	bare := func(port int, print string) string {
		return fmt.Sprintf("https://id.test/#at=localhost:%d&ca=%s", port, print)
	}
	store := &memory{}
	i, _ := open(t, "", about(), store)
	tried := func(port int, print string) idpkit.State { return connect(t, i, bare(port, print)+"&key="+key) }

	there.SetCA(string(ca))
	if s := tried(port, otherPrint); s.Why != idpkit.NotIdp {
		t.Errorf("%+v", s)
	}
	there.SetCA(string(otherCA))
	// The right CA, and a certificate for another name.
	if s := tried(other, otherPrint); s.Status != idpkit.Connecting || s.Reason == "" {
		t.Errorf("%+v", s)
	}
	// Somebody shows the right certificate and does not have its key.
	if s := tried(port, otherPrint); s.Status != idpkit.Connecting || s.Reason == "" {
		t.Errorf("%+v", s)
	}
	asked(t, there, register, 0)

	// Both of them, as while a CA is changed.
	there.SetCA(string(slices.Concat(otherCA, ca)))
	if s := tried(port, print); s != fine {
		t.Fatalf("%+v", s)
	}
	signIn(t, there, i)
	if lines := strings.Split(string(otherCA), "\n"); store.holds(lines[len(lines)-4]) { // the signature
		t.Error("it keeps a certificate that is not in the line")
	}

	// The line for everybody says that idp has another CA now.
	i, _ = open(t, bare(other, otherPrint), about(), store)
	until(t, i, func(s idpkit.State) bool { return s.Status == idpkit.Connecting && s.Reason != "" })
	if !store.holds(fmt.Sprintf("localhost:%d", other)) {
		t.Errorf("%s", store.last())
	}
	// And then that it has the first one again.
	if s := connect(t, i, bare(port, print)); s != fine {
		t.Errorf("%+v", s)
	}
}

// A program that came to its connection in another way does what every other one
// does, and keeps nothing.
func TestAConnectionThatIsKnown(t *testing.T) {
	there := provider(t)
	_, key, _ := strings.Cut(there.Line(), "key=")
	port, ca, print := tlsBefore(t, there, "localhost")
	there.Behind("https://id.test", fmt.Sprintf("https://localhost:%d", port))
	there.SetCA(string(ca))
	first, stop := open(t, fmt.Sprintf("https://id.test/#at=localhost:%d&ca=%s&key=%s", port, print, key), about(), &memory{})
	if first.Connection() != nil {
		t.Error("connected before it began")
	}
	until(t, first, is(idpkit.Connected))
	c := *first.Connection()
	stop()
	if c.Issuer != "https://id.test" || c.ClientID != oidctest.ClientID || c.CA != string(ca) {
		t.Errorf("%+v", c)
	}
	if said := fmt.Sprintf("%v %+v %#v", c, &c, c); strings.Contains(said, string(c.Key)) {
		t.Error("the key is printed")
	}

	before := there.Asked(register)
	c.Address += "/"
	i, err := idpkit.Known(t.Context(), c, about(), quiet)
	if err != nil || i.State() != fine {
		t.Fatal(err)
	}
	signIn(t, there, i)
	asked(t, there, register, before)

	for wrong, change := range map[string]func(*idpkit.Connection){
		"issuer ":                func(c *idpkit.Connection) { c.Issuer = "id.test" },
		"address ":               func(c *idpkit.Connection) { c.Address = "http://idp.internal" },
		"client id: missing":     func(c *idpkit.Connection) { c.ClientID = "" },
		"the program's own key ": func(c *idpkit.Connection) { c.Key = "geheim" },
		"connection: with https": func(c *idpkit.Connection) { c.CA = "" },
		"connection: with http":  func(c *idpkit.Connection) { c.Issuer = "http://localhost" },
	} {
		one := c
		change(&one)
		if _, err := idpkit.Known(t.Context(), one, about(), quiet); err == nil || !strings.HasPrefix(err.Error(), wrong) {
			t.Errorf("%s: %v", wrong, err)
		}
	}
}

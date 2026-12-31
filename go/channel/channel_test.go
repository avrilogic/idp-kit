package channel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	pb "code.jeanavril.com/jean/idp-kit/go/internal/gen/idp/v1"
	"code.jeanavril.com/jean/idp-kit/go/internal/gen/idp/v1/idpv1connect"
	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

// fieldNotes says what it has heard, and answers as it is told.
type fieldNotes struct {
	ways  Ways
	says  string
	heard string
}

func (f *fieldNotes) hear(what string, args ...any) (Ways, error) {
	f.heard = fmt.Sprintf(what, args...)
	switch f.says {
	case "":
		return f.ways, nil
	case "no account":
		return Ways{}, fmt.Errorf("looking: %w", ErrNoAccount)
	case "not allowed":
		return Ways{}, NotAllowed("this guards your notebook")
	case "panic":
		panic("no notebook")
	}
	return Ways{}, errors.New(f.says)
}

func (f *fieldNotes) Ways(_ context.Context, who Person) (Ways, error) {
	return f.hear("ways of %s in %s", who.Account, who.Language)
}

func (f *fieldNotes) ChoosePreset(_ context.Context, who Person, preset Preset) (Ways, error) {
	return f.hear("%s for %s in %s", preset, who.Account, who.Language)
}

func (f *fieldNotes) Choose(_ context.Context, who Person, kind string, listed bool, mail Mail) (Ways, error) {
	return f.hear("%s for %s in %s: %t, %s", kind, who.Account, who.Language, listed, mail)
}

// withDevices is one that shows news on devices as well.
type withDevices struct {
	*fieldNotes
	devices Devices
}

func (w withDevices) Devices(context.Context, Person) (Devices, error) { return w.devices, nil }

func (w withDevices) ChoosePush(_ context.Context, who Person, kind string, push bool) (Ways, error) {
	return w.hear("%s for %s in %s: push %t", kind, who.Account, who.Language, push)
}

var nowhere = slog.New(slog.DiscardHandler)

func TestCases(t *testing.T) {
	raw, err := os.ReadFile("../../cases/channel.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Program struct {
			Preset Preset
			Ways   []struct {
				Kind, Name, Text, Heading string
				Listed                    bool
				Mail                      Mail
				Mails                     []Mail
			}
			Always      []string
			WithoutMail bool `json:"without_mail"`
			Page        string
		}
		Asked []struct {
			Name, Hears, Says string
			Devices           *Devices
			Question, Answer  json.RawMessage
		}
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases.Asked) == 0 {
		t.Fatalf("%d cases, %v", len(cases.Asked), err)
	}
	has := Ways{Preset: cases.Program.Preset, Always: cases.Program.Always, WithoutMail: cases.Program.WithoutMail, Page: cases.Program.Page}
	for _, w := range cases.Program.Ways {
		has.Ways = append(has.Ways, Way(w))
	}
	for _, c := range cases.Asked {
		var q pb.Question
		var want pb.Answer
		if err := errors.Join(protojson.Unmarshal(c.Question, &q), protojson.Unmarshal(c.Answer, &want)); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		notes := &fieldNotes{ways: has, says: c.Says}
		program := Program{notes}
		if c.Devices != nil {
			program.Notifications = withDevices{notes, *c.Devices}
		}
		got := program.answer(t.Context(), &q, nowhere)
		if !proto.Equal(got, &want) || notes.heard != c.Hears {
			t.Errorf("%s: %v after %q", c.Name, got, notes.heard)
		}
	}
	// It has no settings to ask for, or breaks.
	q := &pb.Question{Number: 8, Ask: &pb.Question_Ways{}}
	if got := (Program{}).answer(t.Context(), q, nowhere); got.What != nil {
		t.Errorf("without settings: %v", got)
	}
	if got := (Program{&fieldNotes{says: "panic"}}).answer(t.Context(), q, nowhere); got.GetRefusal().GetCode() != pb.RefusalCode_REFUSAL_CODE_NOT_NOW {
		t.Errorf("after a panic: %v", got)
	}
}

// idp is one that a test plays: each channel goes to `opened`.
type idp struct {
	*httptest.Server
	mu     sync.Mutex
	refuse string
	tokens int
	opened chan *open
}

type open struct {
	idpv1connect.ChannelServiceOpenServerStream
	hello *pb.OpenRequest
	auth  string
	// end closes it, with this.
	end chan error
}

func (i *idp) token(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.tokens++
	w.Header().Set("Content-Type", "application/json")
	if i.refuse != "" || r.FormValue("scope") != "channel" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"error":%q}`, i.refuse)
		return
	}
	_, _ = fmt.Fprintf(w, `{"access_token":"t%d","expires_in":600}`, i.tokens)
}

func (i *idp) asked() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.tokens
}

func (i *idp) refuses(why string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.refuse = why
}

func (i *idp) Open(ctx context.Context, s idpv1connect.ChannelServiceOpenServerStream) error {
	hello, err := s.Receive()
	if err != nil {
		return err
	}
	info, _ := connect.CallInfoForServerContext(ctx)
	o := &open{s, hello, info.RequestHeader().Get("Authorization"), make(chan error, 1)}
	select {
	case i.opened <- o:
	case <-ctx.Done():
		return nil
	}
	select {
	case err := <-o.end:
		return err
	case <-ctx.Done():
		return nil
	}
}

// says is something that idp says, without looking whether it arrives.
func (o *open) says(m *pb.OpenResponse) { _ = o.Send(m) }

func (o *open) welcome() { o.says(&pb.OpenResponse{What: &pb.OpenResponse_Welcome{}}) }

// next is what the program says, without its beats.
func (o *open) next(t *testing.T) *pb.Answer {
	t.Helper()
	for {
		m, err := o.Receive()
		if err != nil {
			t.Fatal(err)
		}
		if a := m.GetAnswer(); a != nil {
			return a
		}
	}
}

type lines struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *lines) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(b)
}

func (l *lines) has(t *testing.T, text string) {
	t.Helper()
	for range 500 {
		l.mu.Lock()
		all := l.text.String()
		l.mu.Unlock()
		if strings.Contains(all, text) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the log does not say %q: %s", text, l.text.String())
}

var hurry = times{
	beat: 20 * time.Millisecond, silence: 400 * time.Millisecond, patience: 2 * time.Second, answer: 100 * time.Millisecond,
	apart: 10 * time.Millisecond, apartAtMost: 20 * time.Millisecond, older: 50 * time.Millisecond,
}

func play(t *testing.T) (*idp, *web.Way) {
	i := &idp{opened: make(chan *open)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth/token", i.token)
	server := connect.NewServer()
	idpv1connect.RegisterChannelServiceHandler(server, i)
	connecthttp.Mount(mux, server)
	i.Server = httptest.NewUnstartedServer(mux)
	i.Config.Protocols = new(http.Protocols)
	i.Config.Protocols.SetHTTP1(true)
	i.Config.Protocols.SetUnencryptedHTTP2(true)
	i.Start()
	t.Cleanup(i.CloseClientConnections)
	return i, &web.Way{HTTP: web.Client(nil), At: i.URL, ID: "notes", Secret: "s"}
}

func (i *idp) next(t *testing.T) *open {
	t.Helper()
	select {
	case o := <-i.opened:
		return o
	case <-time.After(5 * time.Second):
		t.Fatal("no channel")
		return nil
	}
}

func TestKeepsAChannel(t *testing.T) {
	i, way := play(t)
	ways := web.NewWays(nil)
	ctx, stop := context.WithCancel(t.Context())
	log := &lines{}
	keep(ctx, ways, Program{&fieldNotes{ways: Ways{Preset: Own}}}, slog.New(slog.NewTextHandler(log, nil)), hurry)

	// As soon as it is connected, and with a token for this alone.
	ways.Set(way)
	first := i.next(t)
	if subjects := first.hello.GetHello().GetSubjects(); first.auth != "Bearer t1" || len(subjects) != 1 || subjects[0] != pb.Subject_SUBJECT_NOTIFICATIONS {
		t.Fatalf("%q, %v", first.auth, subjects)
	}
	first.welcome()
	log.has(t, "idp can ask this program")
	for n := range uint64(3) {
		first.says(&pb.OpenResponse{What: &pb.OpenResponse_Question{Question: &pb.Question{Number: n, Ask: &pb.Question_Ways{}}}})
	}
	seen := map[uint64]bool{}
	for range 3 {
		a := first.next(t)
		seen[a.Number] = a.GetWays().GetPreset() == pb.WaysPreset_WAYS_PRESET_OWN
	}
	if !seen[0] || !seen[1] || !seen[2] {
		t.Fatal(seen)
	}

	// The token is over: the next one has another.
	first.end <- nil
	second := i.next(t)
	if second.auth != "Bearer t2" {
		t.Fatal(second.auth)
	}
	// It beats, and leaves an idp that says nothing any more.
	second.welcome()
	if m, err := second.Receive(); err != nil || m.GetBeat() == nil {
		t.Fatalf("%v, %v", m, err)
	}
	log.has(t, "it says nothing any more")
	third := i.next(t)
	third.welcome()

	// Another way, and the end of the program.
	other, there := play(t)
	ways.Set(there)
	if _, err := drain(third); err == nil {
		t.Fatal("the old channel goes on")
	}
	last := other.next(t)
	stop()
	if _, err := drain(last); err == nil {
		t.Fatal("it outlives the program")
	}
}

func drain(o *open) (*pb.OpenRequest, error) {
	for {
		if m, err := o.Receive(); err != nil {
			return m, err
		}
	}
}

func TestAnIdpWithoutChannels(t *testing.T) {
	i, way := play(t)
	i.refuses("invalid_scope")
	log := &lines{}
	keep(t.Context(), web.NewWays(way), Program{&fieldNotes{}}, slog.New(slog.NewTextHandler(log, nil)), hurry)
	log.has(t, "level=INFO msg=\"no channel to idp: it is older than this")
	before := i.asked()
	time.Sleep(120 * time.Millisecond)
	if more := i.asked() - before; more > 4 {
		t.Fatalf("%d times", more)
	}
	// Then it has an update, and after it something else is wrong.
	i.refuses("")
	i.next(t).end <- connect.NewError(connect.CodeResourceExhausted, "four are enough")
	log.has(t, "level=WARN msg=\"no channel to idp: resource_exhausted: four are enough")
	i.refuses("invalid_client")
	log.has(t, "idp says 400, invalid_client")
}

func TestWithSettingsOfItsOwn(t *testing.T) {
	i, _ := play(t)
	s := Settings{Address: i.URL, ClientID: "notes", ClientSecret: "s", Log: nowhere}
	if err := Start(t.Context(), s, Program{&fieldNotes{}}); err != nil {
		t.Fatal(err)
	}
	// One way for good, so the next channel goes the same.
	i.next(t).end <- nil
	if second := i.next(t); second.auth != "Bearer t2" {
		t.Fatal(second.auth)
	}
	for _, wrong := range []Settings{{}, {Address: i.URL, ClientID: "notes"}, {Address: "http://idp.example.org:8861", ClientID: "notes", ClientSecret: "s"}} {
		if err := Start(t.Context(), wrong, Program{}); err == nil {
			t.Errorf("%+v is taken", wrong)
		}
	}
}

func TestASlowProgram(t *testing.T) {
	i, way := play(t)
	keep(t.Context(), web.NewWays(way), Program{slow{}}, nowhere, hurry)
	o := i.next(t)
	o.says(&pb.OpenResponse{What: &pb.OpenResponse_Question{Question: &pb.Question{Number: 1, Ask: &pb.Question_Ways{}}}})
	if a := o.next(t); a.GetRefusal().GetCode() != pb.RefusalCode_REFUSAL_CODE_NOT_NOW {
		t.Fatal(a)
	}
}

type slow struct{ Notifications }

func (slow) Ways(ctx context.Context, _ Person) (Ways, error) {
	<-ctx.Done()
	return Ways{}, ctx.Err()
}

var _ io.Writer = (*lines)(nil)

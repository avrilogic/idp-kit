package watch

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"testing"
)

// The cases of cases/watch.json, which the Rust crate passes as well.

type step struct {
	Now int64
	// Asked: without it, idp was asked now, with what is known.
	Asked    *question
	Heard    *heard
	Picture  *picture
	Callback *callback
	Forget   *string
	Ask      *string
	Passes   bool
	Session  *string
	Account  *string
	Found    json.RawMessage

	Ack       []string
	Compare   string
	Trouble   string
	Verdict   verdict
	Why       string
	Is        Is
	Sensitive bool
	Known     *bool
	Claims    json.RawMessage
	Due       *bool
	Said      said
	Holds     *holds
	Left      *[]string
	Done      *string
}

type book struct {
	About   string
	Kept    json.RawMessage
	Stories []struct {
		Says  string
		Kept  json.RawMessage
		Steps []step
		Then  struct {
			Epoch      *int64
			Number     *int64
			FreshAt    *int64 `json:"fresh_at"`
			ComparedAt *int64 `json:"compared_at"`
			Sessions   map[string]string
			Accounts   map[string]string
		}
	}
	AgesAbout string `json:"ages_about"`
	Ages      []struct {
		Age       int64
		SignsIn   bool `json:"signs_in"`
		Is        Is
		Sensitive bool
	}
	TextsAbout string `json:"texts_about"`
	Texts      []struct {
		Says   string
		Change json.RawMessage
		Good   bool
	}
	SignInsAbout string          `json:"sign_ins_about"`
	SignIns      json.RawMessage `json:"sign_ins"`
	EventsAbout  string          `json:"events_about"`
	Events       json.RawMessage
	AnswersAbout string `json:"answers_about"`
	Answers      json.RawMessage
}

func theCases(t *testing.T) (b book) {
	t.Helper()
	raw, err := os.ReadFile("../../cases/watch.json")
	if err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&b); err != nil {
		t.Fatal(err)
	}
	return b
}

// with is this text with some fields changed.
func with(t *testing.T, text, change []byte) []byte {
	t.Helper()
	fields := map[string]any{}
	for _, one := range [][]byte{text, change} {
		if err := json.Unmarshal(one, &fields); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func good(t *testing.T, text []byte) state {
	t.Helper()
	s, err := read(text)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestStories(t *testing.T) {
	all := theCases(t)
	for _, story := range all.Stories {
		t.Run(story.Says, func(t *testing.T) {
			s := state{}.clone()
			if story.Kept == nil {
				s = good(t, all.Kept)
			}
			for i, step := range story.Steps {
				step.play(t, i+1, &s, all.Kept)
			}
			same := func(what string, got int64, want *int64) {
				if want != nil && got != *want {
					t.Errorf("%s is %d, want %d", what, got, *want)
				}
			}
			same("epoch", s.Epoch, story.Then.Epoch)
			same("number", s.Number, story.Then.Number)
			same("fresh_at", s.FreshAt, story.Then.FreshAt)
			same("compared_at", s.ComparedAt, story.Then.ComparedAt)
			states := map[string]string{}
			for sid, one := range s.Sessions {
				states[sid] = one.State
			}
			if want := story.Then.Sessions; want != nil && !reflect.DeepEqual(states, want) {
				t.Errorf("sessions: %v, want %v", states, want)
			}
			states = map[string]string{}
			for sub, one := range s.Accounts {
				states[sub] = one.State
			}
			if want := story.Then.Accounts; want != nil && !reflect.DeepEqual(states, want) {
				t.Errorf("accounts: %v, want %v", states, want)
			}
			// What is kept says the same as what was written.
			text, err := s.text()
			if err != nil {
				t.Fatal(err)
			}
			if again := good(t, text); !reflect.DeepEqual(again, s) {
				t.Errorf("read again: %+v, want %+v", again, s)
			}
		})
	}
}

func (c *step) play(t *testing.T, number int, s *state, kept []byte) {
	t.Helper()
	q := question{At: c.Now, Stream: s.Stream, Number: s.Number}
	if c.Asked != nil {
		q = *c.Asked
	}
	did := func(o outcome) {
		if want := (outcome{c.Ack, c.Compare, c.Trouble}); !reflect.DeepEqual(o, want) {
			t.Errorf("step %d: %+v, want %+v", number, o, want)
		}
	}
	stands := func(is Standing, known bool) {
		if want := (Standing{c.Is, c.Sensitive}); is != want || known != (c.Known == nil || *c.Known) {
			t.Errorf("step %d: %+v, known %v, want %+v", number, is, known, want)
		}
	}
	switch {
	case c.Heard != nil:
		did(s.take(q, *c.Heard, c.Now))
	case c.Picture != nil:
		did(s.see(q, *c.Picture, c.Now))
	case c.Callback != nil:
		if says, why := s.confirm(*c.Callback, c.Now); says != c.Verdict || why != c.Why {
			t.Errorf("step %d: %s, %q, want %s, %q", number, says, why, c.Verdict, c.Why)
		}
	case c.Forget != nil:
		s.end(*c.Forget, c.Now)
	case c.Ask != nil:
		s.ask(*c.Ask)
	case c.Passes:
		s.pass(c.Now)
	case c.Session != nil:
		stands(s.session(*c.Session, c.Now))
	case c.Account != nil:
		stands(s.account(*c.Account, c.Now))
		if c.Claims != nil {
			var want *Claims
			if err := json.Unmarshal(c.Claims, &want); err != nil {
				t.Fatal(err)
			}
			if got := s.Accounts[*c.Account].Claims; !reflect.DeepEqual(got, want) {
				t.Errorf("step %d: claims %+v, want %+v", number, got, want)
			}
		}
	case c.Found != nil:
		*s = s.or(good(t, with(t, kept, c.Found)))
	case c.Due != nil:
		if got := s.due(c.Now); got != *c.Due {
			t.Errorf("step %d: due is %v", number, got)
		}
	case c.Holds != nil:
		if got := s.holds(c.Said); !reflect.DeepEqual(got, *c.Holds) {
			t.Errorf("step %d: holds %+v, want %+v", number, got, *c.Holds)
		}
	case c.Left != nil:
		if got := s.left(); !slices.Equal(got, *c.Left) {
			t.Errorf("step %d: left is %q, want %q", number, got, *c.Left)
		}
	case c.Done != nil:
		s.done(*c.Done)
	default:
		t.Errorf("step %d: nothing happens", number)
	}
}

func TestAges(t *testing.T) {
	all := theCases(t)
	for _, c := range all.Ages {
		s := good(t, all.Kept)
		now := s.FreshAt + c.Age
		// The one that is announced waits for its callback in any case.
		waits := s.Sessions["s-bob"]
		waits.Since = now
		s.Sessions["s-bob"] = waits
		for what, look := range map[string]func() (Standing, bool){
			"a session":  func() (Standing, bool) { return s.session("s-ada", now) },
			"an account": func() (Standing, bool) { return s.account("ada", now) },
		} {
			if is, _ := look(); is != (Standing{c.Is, c.Sensitive}) {
				t.Errorf("%s after %d s: %+v", what, c.Age, is)
			}
		}
		if is, _ := s.account("eve", now); is != (Standing{Is: Closed}) {
			t.Errorf("a closed account after %d s: %+v", c.Age, is)
		}
		says, _ := s.confirm(callback{Txn: "n-bob", Sid: "s-bob", Sub: "bob", Acr: "2"}, now)
		if (says == yes) != c.SignsIn || (says != yes && says != away) {
			t.Errorf("somebody signs in after %d s: %s", c.Age, says)
		}
	}
}

func TestTexts(t *testing.T) {
	all := theCases(t)
	for _, c := range all.Texts {
		if _, err := read(with(t, all.Kept, c.Change)); (err == nil) != c.Good {
			t.Errorf("%s: %v", c.Says, err)
		}
	}
	for _, text := range []string{"", "words", "[]", "null", "{", `{"format":1}x`} {
		if _, err := read([]byte(text)); err == nil {
			t.Errorf("%q can be read", text)
		}
	}
}

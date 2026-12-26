package watch

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"
)

// row is a store that counts what is written.
type row struct {
	text   []byte
	writes int
	broken bool
	// between is called once, before the next write.
	between func()
}

func (r *row) Load(context.Context) ([]byte, error) {
	if r.broken {
		return nil, errors.New("no\nconnection")
	}
	return r.text, nil
}

func (r *row) Swap(_ context.Context, before, after []byte) (bool, error) {
	if f := r.between; f != nil {
		r.between = nil
		f()
	}
	if r.broken {
		return false, errors.New("no\nconnection")
	}
	if !bytes.Equal(r.text, before) {
		return false, nil
	}
	r.text = after
	r.writes++
	return true, nil
}

func keeps(t *testing.T, r *row) *keeper {
	t.Helper()
	k, err := newKeeper(t.Context(), r, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (k *keeper) must(t *testing.T, f func(*state)) {
	t.Helper()
	if err := k.change(t.Context(), f); err != nil {
		t.Fatal(err)
	}
}

func TestTheTimeIsKeptOnceAMinute(t *testing.T) {
	r := &row{}
	k := keeps(t, r)
	fresh := func(at int64) func(*state) { return func(s *state) { s.heardAt(at) } }
	k.must(t, fresh(1000))
	for at := int64(1001); at < 1060; at++ {
		k.must(t, fresh(at))
	}
	if s, _ := k.now(); r.writes != 1 || s.FreshAt != 1059 {
		t.Errorf("%d writes, fresh at %d", r.writes, s.FreshAt)
	}
	// Whoever starts now knows less, not more.
	if s, _ := keeps(t, r).now(); s.FreshAt != 1000 {
		t.Errorf("fresh at %d after a restart", s.FreshAt)
	}
	k.must(t, fresh(1060))
	k.must(t, fresh(1061))
	// Anything else is written at once, and the time with it.
	k.must(t, func(s *state) { s.end("s", 1061) })
	if s := good(t, r.text); r.writes != 3 || s.FreshAt != 1061 {
		t.Errorf("%d writes, fresh at %d", r.writes, s.FreshAt)
	}
	k.must(t, func(s *state) { s.end("s", 1062) })
	if r.writes != 3 {
		t.Error("it writes though nothing is new")
	}
}

func TestSomebodyElseWritesFirst(t *testing.T) {
	r := &row{}
	one, other := keeps(t, r), keeps(t, r)
	one.must(t, func(s *state) { s.end("a", 1000) })
	r.between = func() { other.must(t, func(s *state) { s.end("b", 1000) }) }
	one.must(t, func(s *state) { s.end("c", 1000) })
	if s := good(t, r.text); len(s.Sessions) != 3 {
		t.Errorf("%s", r.text)
	}
	if err := other.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s, _ := other.now(); len(s.Sessions) != 3 {
		t.Errorf("%+v", s)
	}
}

func TestAStoreThatDoesNotWork(t *testing.T) {
	r := &row{broken: true}
	if _, err := newKeeper(t.Context(), r, slog.Default()); err == nil || err.Error() != "the store: noconnection" {
		t.Error(err)
	}
	r.broken = false
	k := keeps(t, r)
	r.broken = true
	if err := k.change(t.Context(), func(s *state) { s.end("a", 1000) }); err == nil || err.Error() != "the store: noconnection" {
		t.Error(err)
	}
	// What is not in the store does not count.
	if s, _ := k.now(); len(s.Sessions) != 0 {
		t.Errorf("%+v", s)
	}
}

func TestWordsInTheStore(t *testing.T) {
	r := &row{text: []byte("words")}
	k := keeps(t, r)
	k.must(t, func(s *state) { s.end("a", 1000) })
	if s := good(t, r.text); len(s.Sessions) != 1 {
		t.Errorf("%s", r.text)
	}
	// While it runs, it goes on with what it knows.
	r.text = []byte("words")
	k.must(t, func(s *state) { s.end("b", 1000) })
	if s := good(t, r.text); len(s.Sessions) != 2 {
		t.Errorf("%s", r.text)
	}
}

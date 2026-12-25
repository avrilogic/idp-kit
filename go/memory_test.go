package idpkit_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	idpkit "code.jeanavril.com/jean/idp-kit/go"
	"code.jeanavril.com/jean/idp-kit/go/oidctest"
)

const description = "/.well-known/openid-configuration"

func kind(err error) idpkit.Kind {
	if r, ok := errors.AsType[*idpkit.Refusal](err); ok {
		return r.Kind
	}
	return ""
}

func service(t *testing.T) (*oidctest.Provider, *idpkit.Provider, func() error, func(time.Duration)) {
	t.Helper()
	there := oidctest.New()
	t.Cleanup(there.Close)
	p, err := idpkit.New(there.Settings(back))
	if err != nil {
		t.Fatal(err)
	}
	signIn := func() error {
		address, trip, err := p.Begin(t.Context(), idpkit.SignIn)
		if err != nil {
			return err
		}
		_, err = p.Finish(t.Context(), trip, there.Visit(address))
		return err
	}
	return there, p, signIn, idpkit.Later(p)
}

func asked(t *testing.T, there *oidctest.Provider, path string, want int) {
	t.Helper()
	if got := there.Asked(path); got != want {
		t.Errorf("%s was asked for %d times, want %d", path, got, want)
	}
}

func TestANewKeyIsFetchedButNotAllTheTime(t *testing.T) {
	there, _, signIn, _ := service(t)
	for range 2 {
		if err := signIn(); err != nil {
			t.Fatal(err)
		}
	}
	asked(t, there, "/keys", 1)

	there.ChangeKey()
	if err := signIn(); kind(err) != idpkit.Invalid {
		t.Error(err)
	}
	asked(t, there, "/keys", 1)
}

func TestKeysAreLookedUpAgain(t *testing.T) {
	there, _, signIn, later := service(t)
	if err := signIn(); err != nil {
		t.Fatal(err)
	}
	there.ChangeKey()
	later(31 * time.Second)
	if err := signIn(); err != nil {
		t.Error(err)
	}
	asked(t, there, "/keys", 2)
	asked(t, there, description, 1)

	// Everything is looked up again after an hour: a key may be withdrawn.
	later(time.Hour)
	if err := signIn(); err != nil {
		t.Error(err)
	}
	asked(t, there, "/keys", 3)
	asked(t, there, description, 2)
}

func TestADeadProviderIsAskedOnce(t *testing.T) {
	there, p, signIn, later := service(t)
	there.Set(oidctest.Switches{Down: true})
	var all sync.WaitGroup
	for range 50 {
		all.Go(func() {
			if _, _, err := p.Begin(t.Context(), idpkit.SignIn); kind(err) != idpkit.Unavailable {
				t.Error(err)
			}
		})
	}
	all.Wait()
	asked(t, there, description, 1)

	there.Set(oidctest.Switches{})
	later(11 * time.Second)
	if err := signIn(); err != nil {
		t.Error(err)
	}
}

func TestTheAnswerNamesEverythingOnceAndWorksOnce(t *testing.T) {
	there, p, _, _ := service(t)
	address, trip, err := p.Begin(t.Context(), idpkit.SignIn)
	if err != nil {
		t.Fatal(err)
	}
	query := there.Visit(address)
	if _, err := p.Finish(t.Context(), trip, query+"&code=x"); kind(err) != idpkit.Invalid {
		t.Error(err)
	}
	asked(t, there, "/token", 0)
	if _, err := p.Finish(t.Context(), trip, query); err != nil {
		t.Error(err)
	}
	if _, err := p.Finish(t.Context(), trip, query); kind(err) != idpkit.Invalid {
		t.Error(err)
	}
}

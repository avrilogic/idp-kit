package watch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	idpkit "code.jeanavril.com/jean/idp-kit/go"
	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

const (
	// keptEvery: so often the time of the last answer is kept, in seconds, if
	// nothing else is new. After a restart it then looks older, never newer.
	keptEvery = 60
	// tries to write while others write, too. Each time one of them got on.
	tries = 50
)

// keeper has the state in memory, and in the store that several processes of the
// program may share.
type keeper struct {
	store idpkit.KeyStore
	log   *slog.Logger

	// Held while the store is read or written. text is what stands there, and
	// freshAt the time in it.
	writing sync.Mutex
	text    []byte
	freshAt int64

	mu   sync.RWMutex
	held state         // never changed in place
	bell chan struct{} // closed when something is new
}

func newKeeper(ctx context.Context, store idpkit.KeyStore, log *slog.Logger) (*keeper, error) {
	k := &keeper{store: store, log: log, held: state{}.clone(), bell: make(chan struct{})}
	return k, k.refresh(ctx)
}

func storeError(err error) error { return fmt.Errorf("the store: %s", web.Clean(err.Error())) }

// now is the state, only to be read, and what is closed when there is another.
func (k *keeper) now() (state, <-chan struct{}) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.held, k.bell
}

func (k *keeper) set(s state) {
	k.mu.Lock()
	k.held = s
	k.mu.Unlock()
	k.ring()
}

// begin forgets everything: the program goes on under another name. It is
// written with the first thing that idp says.
func (k *keeper) begin(issuer, program string) {
	k.writing.Lock()
	defer k.writing.Unlock()
	k.set(state{Issuer: issuer, Program: program}.clone())
}

// ring wakes whoever waits.
func (k *keeper) ring() {
	k.mu.Lock()
	defer k.mu.Unlock()
	close(k.bell)
	k.bell = make(chan struct{})
}

// refresh looks whether another process has written something.
func (k *keeper) refresh(ctx context.Context) error {
	k.writing.Lock()
	defer k.writing.Unlock()
	return k.load(ctx)
}

func (k *keeper) load(ctx context.Context) error {
	text, err := k.store.Load(ctx)
	if err != nil {
		return storeError(err)
	}
	if bytes.Equal(text, k.text) {
		return nil
	}
	k.text, k.freshAt = text, 0
	if text == nil {
		return nil
	}
	found, err := read(text)
	if err != nil {
		k.log.Warn("what was kept about sessions is no use: " + err.Error())
		return nil
	}
	k.freshAt = found.FreshAt
	ours, _ := k.now()
	k.set(ours.or(found))
	return nil
}

// change changes the state, first in the store and then here, also if others do
// so at the same moment: then f is called once more, with what they wrote.
func (k *keeper) change(ctx context.Context, f func(*state)) error {
	k.writing.Lock()
	defer k.writing.Unlock()
	for range tries {
		ours, _ := k.now()
		next := ours.clone()
		f(&next)
		same := next
		same.FreshAt = k.freshAt
		text, err := same.text()
		if err != nil {
			return err
		}
		if since := next.FreshAt - k.freshAt; bytes.Equal(text, k.text) && since >= 0 && since < keptEvery {
			if next.FreshAt != ours.FreshAt {
				k.set(next)
			}
			return nil
		}
		if text, err = next.text(); err != nil {
			return err
		}
		swapped, err := k.store.Swap(ctx, k.text, text)
		if err != nil {
			return storeError(err)
		}
		if swapped {
			k.text, k.freshAt = text, next.FreshAt
			k.set(next)
			return nil
		}
		if err := k.load(ctx); err != nil {
			return err
		}
	}
	return errors.New("the store: it is changed again and again")
}

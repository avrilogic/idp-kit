package watch

import (
	"context"
	"fmt"
	"time"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

const (
	// again: after a failure it is tried again, 1 s, 2 s, 4 s …
	again       = time.Second
	againAtMost = 10 * time.Minute
)

// clearUp tells the program who is gone for good, until it has cleared up.
func (w *Watch) clearUp(ctx context.Context) {
	// Who failed since the last try, and what the log knows of whom.
	failed, told := map[string]bool{}, map[string]string{}
	pause := again
	var timer <-chan time.Time
	for ctx.Err() == nil {
		s, bell := w.kept.now()
		for _, sub := range s.left() {
			if failed[sub] {
				continue
			}
			err := w.program.Gone(ctx, sub)
			if err == nil {
				err = w.kept.change(ctx, func(s *state) { s.done(sub) })
			}
			if err == nil {
				// The account is separated: idp hears it with a comparison.
				w.Changed()
				continue
			}
			if ctx.Err() != nil {
				return
			}
			if len(failed) == 0 {
				timer = time.After(pause)
			}
			failed[sub] = true
			if why := web.Clean(err.Error()); told[sub] != why {
				w.log.Warn(fmt.Sprintf("the program has not cleared up after %q, who is gone: %s", web.Clean(sub), why))
				told[sub] = why
			}
		}
		if len(failed) == 0 {
			pause, timer = again, nil
			if len(told) > 0 {
				w.log.Info("the program has cleared up after everybody who is gone")
				clear(told)
			}
		}
		select {
		case <-bell:
		case <-timer:
			clear(failed)
			pause = min(pause*2, againAtMost)
		case <-ctx.Done():
		}
	}
}

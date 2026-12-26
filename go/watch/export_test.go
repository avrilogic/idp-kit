package watch

import (
	"context"
	"time"

	idpkit "code.jeanavril.com/jean/idp-kit/go"
)

// StartWith is Start for tests that do not wait five seconds, and that let hours
// pass.
func StartWith(ctx context.Context, s Settings, program Program, store idpkit.KeyStore, confirm time.Duration, clock func() int64) (*Watch, error) {
	return start(ctx, s, program, store, times{confirm, clock})
}

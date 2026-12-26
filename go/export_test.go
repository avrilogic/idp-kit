package idpkit

import "time"

// Later lets time pass for the memory of a provider. Tokens are judged by the
// real clock.
func Later(p *Provider) func(time.Duration) {
	return func(d time.Duration) {
		before := p.now
		p.now = func() time.Time { return before().Add(d) }
	}
}

var Pace = pace

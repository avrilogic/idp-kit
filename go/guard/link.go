package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
	"code.jeanavril.com/jean/idp-kit/go/rights"
)

const (
	// wait: so long idp may, for something new.
	wait = 25 * time.Second
	// maxBundle: bytes of the rights; 10,000 people are under 2 MB.
	maxBundle = 16 << 20
	maxAnswer = 1 << 20
	// apart: between two questions that brought nothing, and after many failures.
	apart       = time.Second
	apartAtMost = 30 * time.Second
	// keptEvery: so often the time of the last answer is kept, in seconds. After
	// a restart the rights then look older than they are, never newer.
	keptEvery = 60
)

// Store is one text in the program's own store, for the time without idp. What
// stands in it is the kit's business.
type Store interface {
	// Load is the text that was saved last; nil: there is none yet.
	Load(ctx context.Context) ([]byte, error)
	// Save puts it in place of the one before.
	Save(ctx context.Context, text []byte) error
}

// The formats of the rights that this kit reads: with keys, and with programs. The
// second is asked for only if the program takes others in: that is how idp knows
// it.
const (
	withKeys     = 2
	withPrograms = 3
)

type link struct {
	*Guard
	// way is the one that is used.
	way   *web.Way
	store Store
	// text holds the rights as they came, kept is when this was kept.
	text []byte
	kept int64
	// whole: ask for the rights also if they are the same. Ours are of an idp
	// that knew no keys or programs, or of a kit, and idp counts them in its
	// versions.
	whole bool
	// reads is the newest format that was asked for.
	reads int64
	// hurried is when somebody last did not want to wait for the next question.
	hurried time.Time
	// said is what was logged last about the manifest.
	said string
}

// goBy goes by this way from now on. Rights that were given to the program under
// another name count no more.
func (l *link) goBy(ctx context.Context, way *web.Way) error {
	before := l.way
	l.way = way
	if before != nil && before.ID != way.ID {
		l.mu.Lock()
		l.bundle = nil
		l.mu.Unlock()
	}
	if l.Bundle() != nil {
		return nil
	}
	return l.takeWhatWasKept(ctx)
}

func (l *link) takeWhatWasKept(ctx context.Context) error {
	text, err := l.store.Load(ctx)
	if err != nil {
		return fmt.Errorf("the store: %w", err)
	}
	if text == nil {
		return nil
	}
	var kept struct {
		Heard  *int64          `json:"heard"`
		Bundle json.RawMessage `json:"bundle"`
	}
	bundle := &rights.Bundle{}
	if err = json.Unmarshal(text, &kept); err == nil && kept.Heard == nil {
		err = errors.New("something is missing")
	}
	if err == nil {
		bundle, err = rights.Read(kept.Bundle)
	}
	if err == nil && bundle.Program != l.way.ID {
		err = fmt.Errorf("they are for %q", web.Clean(bundle.Program))
	}
	if err != nil {
		l.log.Warn("the kept rights are no use: " + err.Error())
		return nil
	}
	l.mu.Lock()
	l.bundle, l.heard = bundle, *kept.Heard
	l.mu.Unlock()
	l.text, l.kept, l.whole = kept.Bundle, *kept.Heard, true
	return nil
}

func (l *link) run(ctx context.Context) {
	sent, failed := false, 0
	for ctx.Err() == nil {
		// Not connected: nobody is asked until that changes.
		way := l.ways.Wait(ctx)
		if way == nil {
			return
		}
		if way != l.way {
			sent = false
			if err := l.goBy(ctx, way); err != nil {
				l.log.Warn(err.Error())
			}
		}
		sent = sent || l.introduce(ctx)
		// What could not be sent is sent again soon.
		most := wait
		if !sent {
			most = time.Second
		}
		round := l.next.Load()
		wanted := round.isWanted()
		if wanted {
			// One a second for all together.
			sleep(ctx, time.Until(l.hurried.Add(apart)), nil, nil)
			l.hurried, most = time.Now(), 0
			l.next.Store(newRound())
		}
		news, err := l.fetch(ctx, most, round)
		if ctx.Err() != nil {
			return
		}
		if wanted {
			round.answer(err == nil)
		}
		if errors.Is(err, errHurry) {
			continue
		}
		if err != nil {
			failed++
			l.whole = true // it may be another idp that comes back
			l.troubled(err.Error())
			l.pause(ctx, failed)
			continue
		}
		failed = 0
		l.troubled("")
		if !news {
			sleep(ctx, apart, nil, l.next.Load().wanted)
		}
	}
}

// troubled tells the log when something else is wrong than before, not each
// time.
func (l *link) troubled(now string) {
	l.mu.Lock()
	before := l.trouble
	l.trouble = now
	l.mu.Unlock()
	switch now {
	case before:
	case "":
		l.log.Info("idp answers about rights")
	default:
		l.log.Warn("no news about rights: " + now)
	}
}

// sleep ends early when ctx does, when somebody wants a look, or is in a hurry.
func sleep(ctx context.Context, d time.Duration, look, hurry <-chan struct{}) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-look:
	case <-hurry:
	case <-ctx.Done():
	}
}

// pause: 1 s, 2 s, 4 s … 30 s, and only half of that by chance: many programs
// would come back at the same moment.
func (l *link) pause(ctx context.Context, failed int) {
	most := min(apart<<(min(failed, 6)-1), apartAtMost)
	pause := time.Duration(float64(most) * (0.5 + rand.Float64()/2))
	// Somebody whom the copy does not know makes it shorter, but does not take it
	// away.
	first := min(pause, apart)
	sleep(ctx, first, nil, nil)
	sleep(ctx, pause-first, l.look, l.next.Load().wanted)
}

func (l *link) ask(ctx context.Context, path string, form url.Values, patience time.Duration, most int64) (web.Answer, error) {
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	r, err := l.way.Post(ctx, l.way.At+"/permissions/"+path, form, true)
	if err != nil {
		return web.Answer{}, err
	}
	return l.way.Call(r, most)
}

// introduce sends the manifest. True: idp has said what it thinks of it. False:
// it has to be sent again.
func (l *link) introduce(ctx context.Context) bool {
	form := url.Values{"manifest": {l.manifest.text}}
	done, trouble, text := false, true, ""
	if answer, err := l.ask(ctx, "manifest", form, web.Patience, maxAnswer); err != nil {
		text = err.Error()
	} else {
		done, trouble, text = manifestAnswer(answer)
	}
	if l.said != text && ctx.Err() == nil {
		l.said = text
		if trouble {
			l.log.Warn("manifest: " + text)
		} else {
			l.log.Info("manifest: " + text)
		}
	}
	return done
}

// errHurry: somebody could not wait for the end of the question.
var errHurry = errors.New("somebody is in a hurry")

// fetch asks for the rights. True: there were newer ones. False: ours are the
// newest. If it may wait, it breaks off when somebody wants the round.
func (l *link) fetch(ctx context.Context, most time.Duration, round *round) (news bool, err error) {
	reads := int64(withKeys)
	if l.takesPrograms.Load() {
		reads = withPrograms
	}
	if l.reads != reads {
		l.reads, l.whole = reads, true
	}
	form := url.Values{"wait": {strconv.Itoa(int(most / time.Second))}, "mode": {string(l.mode)}, "reads": {strconv.FormatInt(reads, 10)}}
	own, have := l.Bundle(), "none"
	if own != nil && (own.Format >= reads || !l.whole) {
		have = own.At.String()
		form.Set("have", have)
	}
	if l.knowsWhere.Load() {
		form.Set("where", "known")
	}
	// Twice is better than never.
	used := l.takeUsed()
	defer func() {
		if err != nil {
			l.use(used)
		}
	}()
	if len(used.keys) > 0 {
		form.Set("used", strings.Join(used.keys, " "))
	}
	if len(used.programs) > 0 {
		form.Set("programs_used", strings.Join(used.programs, " "))
	}
	asking, cancel := context.WithCancel(ctx)
	defer cancel()
	if most > 0 {
		go func() {
			select {
			case <-round.wanted:
				cancel()
			case <-asking.Done():
			}
		}()
	}
	answer, err := l.ask(asking, "bundle", form, most+web.Patience, maxBundle)
	if err != nil {
		if most > 0 && round.isWanted() {
			err = errHurry
		}
		return false, err
	}
	heard := l.clock()
	switch answer.Status {
	case http.StatusOK:
		bundle, err := rights.Read(answer.Body)
		switch {
		case err != nil:
			return false, fmt.Errorf("rights that this kit cannot read: %s", web.Clean(err.Error()))
		case bundle.Program != l.way.ID:
			return false, fmt.Errorf("rights for another program, %q", web.Clean(bundle.Program))
		case own != nil && bundle.At.Before(own.At):
			return false, fmt.Errorf("rights %s are older than ours, %s", bundle.At, own.At)
		}
		l.text = answer.Body
		// The store first: what is in use must still be known after a restart, or
		// an older state could come back.
		if err := l.keep(ctx, heard); err != nil {
			return false, err
		}
		l.mu.Lock()
		l.bundle, l.heard = bundle, heard
		l.mu.Unlock()
		l.whole = false
		news := own == nil || own.At != bundle.At
		if news {
			l.log.Info("rights " + bundle.At.String() + " are here")
		}
		return news, nil
	case http.StatusNoContent:
		if at := answer.Header.Get("Idp-Bundle"); own == nil || at != have {
			return false, fmt.Errorf("nothing newer than %q, and ours are %s", web.Clean(at), have)
		}
		l.mu.Lock()
		l.heard = heard
		l.mu.Unlock()
		if since := heard - l.kept; since < 0 || since >= keptEvery {
			if err := l.keep(ctx, heard); err != nil {
				l.log.Warn(err.Error())
			}
		}
		return false, nil
	}
	return false, errors.New(web.Refused(answer))
}

func (l *link) keep(ctx context.Context, heard int64) error {
	text := fmt.Appendf(nil, `{"heard":%d,"bundle":%s}`, heard, l.text)
	if err := l.store.Save(ctx, text); err != nil {
		return fmt.Errorf("rights cannot be kept: %s", web.Clean(err.Error()))
	}
	l.kept = heard
	return nil
}

type words struct {
	Accepted any    `json:"accepted"`
	State    string `json:"state"`
	Version  int64  `json:"version"`
	Errors   []struct {
		At   string `json:"at"`
		Says string `json:"says"`
	} `json:"errors"`
}

// manifestAnswer says whether it was an answer to the manifest, whether it is
// trouble, and the text.
func manifestAnswer(answer web.Answer) (done, trouble bool, text string) {
	var w words
	_ = json.Unmarshal(answer.Body, &w)
	accepted, isNumber := w.Accepted.(float64)
	switch answer.Status {
	case http.StatusOK:
		switch {
		case w.State == "accepted":
			return true, false, fmt.Sprintf("version %d counts", w.Version)
		case w.State == "waiting" && isNumber:
			return true, true, fmt.Sprintf("version %d waits for an administrator of idp, %.0f goes on", w.Version, accepted)
		case w.State == "waiting":
			return true, true, fmt.Sprintf("version %d waits for an administrator of idp", w.Version)
		case w.State == "older":
			return true, false, fmt.Sprintf("version %d is older than %.0f, which goes on", w.Version, accepted)
		}
		return true, true, "idp says something that this kit does not know"
	case http.StatusUnprocessableEntity:
		var some []string
		for _, e := range w.Errors[:min(len(w.Errors), 20)] {
			some = append(some, web.Clean(e.At)+": "+web.Clean(e.Says))
		}
		if more := len(w.Errors) - len(some); more > 0 {
			some = append(some, fmt.Sprintf("and %d more", more))
		}
		return true, true, "idp refuses it: " + strings.Join(some, "; ")
	case http.StatusConflict:
		text := web.Refused(answer)
		if software, isText := w.Accepted.(string); isText {
			text += ", it knows " + web.Clean(software)
		}
		return true, true, text
	case http.StatusBadRequest:
		return true, true, web.Refused(answer)
	}
	// Too much at once, away, or not set up yet: that can change.
	return false, true, web.Refused(answer)
}

// Package channel lets people set in idp what this program tells them, and how.
// The program keeps its settings, its rules and its own page: idp asks for them
// when somebody looks, over a channel that the program opens and keeps open. So
// it needs no address that idp could reach.
//
//	// Beside the guard and the watch, over the same connection. It ends with ctx.
//	channel.Keep(ctx, idp, channel.Program{Notifications: settings{}}, log)
//
// An idp that is older than channels says so, and is asked again later. Without
// a channel everything else goes on: idp shows that the settings are at the
// program only, or that it is not reached.
package channel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	idpkit "code.jeanavril.com/jean/idp-kit/go"
	pb "code.jeanavril.com/jean/idp-kit/go/internal/gen/idp/v1"
	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

// Settings say how the program reaches idp, if it is not connected by
// [idpkit.Idp].
type Settings struct {
	// Address is idp's internal one, https://idp.internal:8861. The public one
	// does not answer.
	Address string
	// ClientID and ClientSecret are the program's name and password at idp, as
	// for signing in.
	ClientID     string
	ClientSecret idpkit.Secret
	// CA is the certificate of idp's own CA, as PEM. Then no other is believed.
	// Empty: those of the system.
	CA []byte
	// Log is where lines go; nil: slog.Default().
	Log *slog.Logger
}

// Program is what a program can be asked. What is nil is not asked for.
type Program struct {
	Notifications Notifications
}

// Notifications are the settings of what the program tells people. Each call has
// three seconds, since somebody is looking at a page, and several may run at the
// same time. The error is [ErrNoAccount] or [NotAllowed]; with any other one the
// program counts as not reached for this question, and the log says why.
type Notifications interface {
	// Ways says how they go for this person.
	Ways(ctx context.Context, who Person) (Ways, error)
	// ChoosePreset changes all kinds at once, and says how they go then.
	ChoosePreset(ctx context.Context, who Person, preset Preset) (Ways, error)
	// Choose changes one kind, and says how they go then. The rules are the same
	// as on the program's own page: what guards an account stays as it is.
	Choose(ctx context.Context, who Person, kind string, listed bool, mail Mail) (Ways, error)
}

// WithDevices is for the Notifications of a program that shows news on phones
// and browsers as well, also when no page is open.
type WithDevices interface {
	Notifications
	// Devices says what those of this person show. idp asks for it with each
	// answer.
	Devices(ctx context.Context, who Person) (Devices, error)
	// ChoosePush changes whether the devices show one kind, and says how all go
	// then.
	ChoosePush(ctx context.Context, who Person, kind string, push bool) (Ways, error)
}

// Devices are the phones and browsers that show news by themselves.
type Devices struct {
	// Count: so many this person has signed up in the program.
	Count uint32
	// Show are the kinds that they show, each as in Way.Kind.
	Show []string
}

const noDevices = NotAllowed("this program shows nothing on devices")

// ErrNoAccount: nobody in the program belongs to this account.
var ErrNoAccount = errors.New("nobody here belongs to this account")

// NotAllowed: the rules of the program are against it. The text is shown to the
// person, one line in their language if the program speaks it.
type NotAllowed string

func (n NotAllowed) Error() string { return string(n) }

// Person is whom idp asks about.
type Person struct {
	// Account is their Person.Subject.
	Account string
	// Language is what they read, such as "de" or "pt-BR". Empty: they did not
	// say.
	Language string
}

// Mail is when a mail comes.
type Mail string

// What there is to choose from for a kind.
const (
	AtOnce Mail = "at_once"
	// Daily is one mail with everything since the last one.
	Daily Mail = "daily"
	Never Mail = "never"
)

// Preset is a choice for all kinds at once.
type Preset string

// The same three in every program.
const (
	// Quiet: at once only what cannot wait.
	Quiet Preset = "quiet"
	// All of them by mail, at once.
	All Preset = "all"
	// Own is what somebody has chosen for each kind.
	Own Preset = "own"
)

// Ways are what a program tells somebody, in words that they understand. idp
// shows plain text, one line each, and cuts what is too long.
type Ways struct {
	Preset Preset
	// Ways are the kinds that leave a choice and that this person can hear of.
	Ways []Way
	// Always is what comes in any case, in words.
	Always []string
	// WithoutMail: the program sends no mails, since it has no mail server.
	WithoutMail bool
	// Page is the program's own one for all this, as a path: "/settings".
	Page string
}

// Way is how one kind goes.
type Way struct {
	// Kind is its name in the program, for Choose.
	Kind string
	Name string
	Text string
	// Heading: kinds with the same one stand together.
	Heading string
	// Listed: it is in the list in the program.
	Listed bool
	Mail   Mail
	// Mails are what there is to choose from.
	Mails []Mail
}

var (
	mails = map[Mail]pb.MailWay{
		AtOnce: pb.MailWay_MAIL_WAY_AT_ONCE, Daily: pb.MailWay_MAIL_WAY_DAILY, Never: pb.MailWay_MAIL_WAY_NEVER,
	}
	presets = map[Preset]pb.WaysPreset{
		Quiet: pb.WaysPreset_WAYS_PRESET_QUIET, All: pb.WaysPreset_WAYS_PRESET_ALL, Own: pb.WaysPreset_WAYS_PRESET_OWN,
	}
)

// named finds the kit's word for one of idp's. None: idp is newer.
func named[W ~string, P comparable](words map[W]P, wanted P) (W, bool) {
	for word, one := range words {
		if one == wanted {
			return word, true
		}
	}
	return "", false
}

func (w Ways) message(d *Devices) *pb.ProgramWays {
	m := &pb.ProgramWays{Preset: presets[w.Preset], Always: w.Always, WithoutMail: w.WithoutMail, Page: w.Page}
	if d != nil {
		m.WithPush, m.Devices = true, d.Count
	}
	for _, one := range w.Ways {
		way := &pb.ProgramWay{
			Kind: one.Kind, Name: one.Name, Text: one.Text, Heading: one.Heading, Listed: one.Listed, Mail: mails[one.Mail],
			Push: d != nil && slices.Contains(d.Show, one.Kind),
		}
		for _, mail := range one.Mails {
			way.Mails = append(way.Mails, mails[mail])
		}
		m.Ways = append(m.Ways, way)
	}
	return m
}

func (p Program) subjects() (all []pb.Subject) {
	if p.Notifications != nil {
		all = append(all, pb.Subject_SUBJECT_NOTIFICATIONS)
	}
	return all
}

// answer asks the program. An answer without words means that it does not know
// the question: idp is newer.
func (p Program) answer(ctx context.Context, q *pb.Question, log *slog.Logger) *pb.Answer {
	a := &pb.Answer{Number: q.GetNumber()}
	ways, devices, known, err := p.ask(ctx, q)
	var no NotAllowed
	switch {
	case !known:
	case err == nil:
		a.What = &pb.Answer_Ways{Ways: ways.message(devices)}
	case errors.Is(err, ErrNoAccount):
		a.What = refusal(pb.RefusalCode_REFUSAL_CODE_NO_ACCOUNT, "")
	case errors.As(err, &no):
		a.What = refusal(pb.RefusalCode_REFUSAL_CODE_NOT_ALLOWED, string(no))
	default:
		log.Warn("a question of idp was not answered: " + web.Clean(err.Error()))
		a.What = refusal(pb.RefusalCode_REFUSAL_CODE_NOT_NOW, "")
	}
	return a
}

func refusal(code pb.RefusalCode, text string) *pb.Answer_Refusal {
	return &pb.Answer_Refusal{Refusal: &pb.Refusal{Code: code, Text: text}}
}

func (p Program) ask(ctx context.Context, q *pb.Question) (ways Ways, devices *Devices, known bool, err error) {
	// It is not on a goroutine of the program, where a panic would be its own.
	defer func() {
		if r := recover(); r != nil {
			known, err = true, fmt.Errorf("the program panics: %v", r)
		}
	}()
	n, who := p.Notifications, Person{Account: q.GetAccount(), Language: web.Clean(q.GetLanguage())}
	if n == nil {
		return Ways{}, nil, false, nil
	}
	with, has := n.(WithDevices)
	switch ask := q.GetAsk().(type) {
	case *pb.Question_Ways:
		known = true
		ways, err = n.Ways(ctx, who)
	case *pb.Question_Preset:
		var preset Preset
		if preset, known = named(presets, ask.Preset.GetPreset()); known {
			ways, err = n.ChoosePreset(ctx, who, preset)
		}
	case *pb.Question_Way:
		var mail Mail
		if mail, known = named(mails, ask.Way.GetMail()); known {
			ways, err = n.Choose(ctx, who, ask.Way.GetKind(), ask.Way.GetListed(), mail)
		}
	case *pb.Question_Push:
		known, err = true, noDevices
		if has {
			ways, err = with.ChoosePush(ctx, who, ask.Push.GetKind(), ask.Push.GetPush())
		}
	}
	if !known || err != nil || !has {
		return ways, nil, known, err
	}
	all, err := with.Devices(ctx, who)
	return ways, &all, true, err
}

// times are how long things take. Tests are in a hurry.
type times struct {
	// beat: so often each side says that it is there, and silence: so long nobody
	// has to hear anything before the channel counts as dead.
	beat, silence time.Duration
	// patience is for the token and until idp welcomes the program.
	patience time.Duration
	// answer: so long idp waits for one.
	answer time.Duration
	// apart: between two tries, after the first failure and after many.
	apart, apartAtMost time.Duration
	// older: until an idp without channels is asked again.
	older time.Duration
}

var usual = times{
	beat: 20 * time.Second, silence: 60 * time.Second, patience: web.Patience, answer: 3 * time.Second,
	apart: time.Second, apartAtMost: 30 * time.Second, older: 10 * time.Minute,
}

// Keep opens a channel to idp and the next one whenever it ends, until ctx does.
// It returns at once. A program that is not connected yet opens one as soon as
// it is. Log is where lines go; nil: slog.Default().
//
// Several copies of a program may each keep one: idp asks the newest.
func Keep(ctx context.Context, idp *idpkit.Idp, program Program, log *slog.Logger) {
	keep(ctx, idp.Ways(), program, log, usual)
}

// Start does the same for a program whose settings somebody carried to it. The
// error: settings that cannot work.
func Start(ctx context.Context, s Settings, program Program) error {
	ways, err := web.Fixed(s.Address, s.ClientID, string(s.ClientSecret), s.CA, "")
	if err == nil {
		keep(ctx, ways, program, s.Log, usual)
	}
	return err
}

func keep(ctx context.Context, ways *web.Ways, program Program, log *slog.Logger, t times) {
	if log == nil {
		log = slog.Default()
	}
	k := &keeper{ways: ways, program: program, log: log, times: t}
	go k.run(ctx)
}

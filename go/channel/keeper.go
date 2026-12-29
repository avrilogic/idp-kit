package channel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	idpkit "code.jeanavril.com/jean/idp-kit/go"
	pb "code.jeanavril.com/jean/idp-kit/go/internal/gen/idp/v1"
	"code.jeanavril.com/jean/idp-kit/go/internal/gen/idp/v1/idpv1connect"
	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

const (
	scope     = "channel"
	maxAnswer = 1 << 20
	// maxMessage: bytes of one message of idp.
	maxMessage = 256 << 10
)

var (
	errOlder  = errors.New("it is older than this and cannot ask programs yet")
	errSilent = errors.New("it says nothing any more")
	errShort  = errors.New("it ends each channel at once")
)

type keeper struct {
	times
	ways    *web.Ways
	program Program
	log     *slog.Logger
	// trouble is what the log heard last. "-": nothing yet.
	trouble string
}

func (k *keeper) run(ctx context.Context) {
	k.trouble = "-"
	failed := 0
	for ctx.Err() == nil {
		// Not connected: nobody is asked until that changes.
		way := k.ways.Wait(ctx)
		if way == nil {
			return
		}
		turn, done := k.ways.While(ctx, way)
		began := time.Now()
		welcome, err := k.once(turn, way)
		if err == nil && time.Since(began) < k.apart {
			err = errShort
		}
		switch {
		case turn.Err() != nil: // the program ends, or goes another way
			failed = 0
		case err == nil: // the token is over; the next one at once
			failed = 0
		case errors.Is(err, errOlder):
			failed = 0
			k.troubled(slog.LevelInfo, err)
			sleep(turn, k.older)
		default:
			if welcome {
				failed = 0
			}
			failed++
			k.troubled(slog.LevelWarn, err)
			k.pause(turn, failed)
		}
		done()
	}
}

// troubled tells the log when something else is wrong than before, not each
// time. Nil: nothing is.
func (k *keeper) troubled(level slog.Level, err error) {
	now, text := "", "idp can ask this program"
	if err != nil {
		now = web.Line(err.Error(), 200)
		text = "no channel to idp: " + now
	}
	if now != k.trouble {
		k.trouble = now
		k.log.Log(context.Background(), level, text)
	}
}

func sleep(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// pause: 1 s, 2 s, 4 s … 30 s, and only half of that by chance: many programs
// would come back at the same moment.
func (k *keeper) pause(ctx context.Context, failed int) {
	most := min(k.apart<<(min(failed, 6)-1), k.apartAtMost)
	sleep(ctx, time.Duration(float64(most)*(0.5+rand.Float64()/2)))
}

// proof is a token for one channel. It ends with the token, so none is kept.
func (k *keeper) proof(ctx context.Context, way *web.Way) (idpkit.Secret, error) {
	ctx, cancel := context.WithTimeout(ctx, k.patience)
	defer cancel()
	r, err := way.Post(ctx, way.At+"/oauth/token", url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}, true)
	if err != nil {
		return "", err
	}
	answer, err := way.Call(r, maxAnswer)
	if err != nil {
		return "", err
	}
	var said struct {
		Token string `json:"access_token"`
		Error string `json:"error"`
	}
	err = json.Unmarshal(answer.Body, &said)
	switch {
	case said.Error == "invalid_scope":
		return "", errOlder
	case answer.Status != http.StatusOK:
		return "", errors.New(web.Refused(answer))
	case err != nil || said.Token == "":
		return "", errors.New("idp gives no token")
	}
	return idpkit.Secret(said.Token), nil
}

// line is a connection of its own: two ways at once need HTTP/2, also without
// TLS on this machine.
func line(way *web.Way) *http.Client {
	client := *way.HTTP
	if t, ok := client.Transport.(*http.Transport); ok {
		t = t.Clone()
		t.Protocols = new(http.Protocols)
		t.Protocols.SetHTTP2(true)
		t.Protocols.SetUnencryptedHTTP2(strings.HasPrefix(way.At, "http://"))
		client.Transport = t
	}
	return &client
}

// once opens a channel and answers until it ends. Without an error idp has ended
// it, as it does when the token is over.
func (k *keeper) once(ctx context.Context, way *web.Way) (welcome bool, err error) {
	token, err := k.proof(ctx, way)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	client := line(way)
	defer client.CloseIdleConnections()
	call, info := connect.NewClientContext(ctx)
	info.RequestHeader().Set("Authorization", "Bearer "+string(token))
	info.RequestHeader().Set("User-Agent", "idp-kit")
	transport := connecthttp.NewTransport(client, way.At, connecthttp.WithReadMaxBytes(maxMessage))
	stream, err := idpv1connect.NewChannelServiceClient(connect.NewClient(transport)).Open(call)
	if err != nil {
		return false, err
	}
	defer func() { _ = stream.Close() }()

	// Not in the loop below: one that waits until idp takes something hears
	// nothing.
	quiet := time.AfterFunc(k.patience, func() { cancel(errSilent) })
	defer quiet.Stop()
	said, over := make(chan *pb.OpenResponse), make(chan error, 1)
	why := func(err error) error {
		switch {
		case errors.Is(context.Cause(ctx), errSilent):
			return errSilent
		case errors.Is(err, io.EOF):
			return nil
		case connect.CodeOf(err) == connect.CodeUnimplemented:
			return errOlder
		}
		return err
	}
	send := func(m *pb.OpenRequest) error {
		if err := stream.Send(m); err != nil {
			if errors.Is(err, io.EOF) {
				// It is over there, and only listening says why.
				select {
				case err := <-over:
					return err
				case <-ctx.Done():
				}
			}
			return err
		}
		return nil
	}
	if err := stream.Send(&pb.OpenRequest{What: &pb.OpenRequest_Hello{Hello: &pb.Hello{Subjects: k.program.subjects()}}}); err != nil && !errors.Is(err, io.EOF) {
		return false, why(err)
	}
	go func() {
		for {
			m, err := stream.Receive()
			if err != nil {
				over <- err
				return
			}
			select {
			case said <- m:
			case <-ctx.Done():
				over <- ctx.Err()
				return
			}
		}
	}()

	answers := make(chan *pb.Answer)
	beat := time.NewTicker(k.beat)
	defer beat.Stop()
	for {
		var next *pb.OpenRequest
		select {
		case err := <-over:
			return welcome, why(err)
		case m := <-said:
			quiet.Reset(k.silence)
			switch what := m.GetWhat().(type) {
			case *pb.OpenResponse_Welcome:
				welcome = true
				k.troubled(slog.LevelInfo, nil)
			case *pb.OpenResponse_Question:
				go k.answer(ctx, what.Question, answers)
			}
			continue
		case a := <-answers:
			next = &pb.OpenRequest{What: &pb.OpenRequest_Answer{Answer: a}}
		case <-beat.C:
			next = &pb.OpenRequest{What: &pb.OpenRequest_Beat{Beat: &pb.Beat{}}}
		}
		if err := send(next); err != nil {
			return welcome, why(err)
		}
	}
}

func (k *keeper) answer(ctx context.Context, q *pb.Question, answers chan<- *pb.Answer) {
	asked, cancel := context.WithTimeout(ctx, k.times.answer)
	defer cancel()
	a := k.program.answer(asked, q, k.log)
	select {
	case answers <- a:
	case <-ctx.Done():
	}
}

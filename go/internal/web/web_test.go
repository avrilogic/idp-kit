package web

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"
)

// names is a server that knows one name with two addresses on this machine.
func names(t *testing.T) *net.Resolver {
	t.Helper()
	here, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = here.Close() })
	go func() {
		q := make([]byte, 512)
		for {
			n, from, err := here.ReadFrom(q)
			if err != nil {
				return
			}
			// The question ends with its type and class, five bytes after the name.
			end := 12 + strings.IndexByte(string(q[12:n]), 0) + 5
			a := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, q[12:end]...)
			if binary.BigEndian.Uint16(q[end-4:]) == 1 {
				a[7] = 2
				for _, last := range []byte{2, 1} {
					a = append(a, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, last)
				}
			}
			_, _ = here.WriteTo(a, from)
		}
	}()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "udp", here.LocalAddr().String())
	}}
}

// Two instances of idp, and the first one says nothing.
func TestTheNextAddress(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	var tried []string
	before := dialer
	defer func() { dialer = before }()
	mine := *before
	mine.Resolver = names(t)
	mine.ControlContext = func(ctx context.Context, _, address string, _ syscall.RawConn) error {
		tried = append(tried, address)
		if strings.HasPrefix(address, "127.0.0.2:") {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}
	dialer = &mine

	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://idp.internal.test:"+port, nil)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	answer, err := Call(Blind(), r, 100)
	if err != nil || answer.Status != http.StatusNotFound {
		t.Fatalf("%v, tried %q", err, tried)
	}
	if took := time.Since(began); len(tried) != 2 || took < 1500*time.Millisecond || took > 3*time.Second {
		t.Errorf("%s, tried %q", took, tried)
	}
}

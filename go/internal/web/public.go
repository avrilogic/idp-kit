package web

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
)

// Inside is what is said about every address that is not public.
const Inside = "no public address"

// here has the providers for tests that run in this program. They are on this
// machine, and nothing else on it is let through because of them.
var here sync.Map

// Here lets one through, by its host and port, or no more.
func Here(at string, runs bool) {
	if runs {
		here.Store(at, true)
	} else {
		here.Delete(at)
	}
}

func isHere(at string) bool {
	_, runs := here.Load(at)
	return runs
}

// Open: https, and a name. No honest provider is called by an address of its
// own.
func Open(u *url.URL) bool {
	if isHere(u.Host) {
		return true
	}
	// Whatever ends in a number is an address: 2130706433, 0x7f.1.
	name := strings.TrimSuffix(u.Hostname(), ".")
	last := name[strings.LastIndexByte(name, '.')+1:]
	number := strings.IndexAny(last, "0123456789") == 0
	return u.Scheme == "https" && name != "" && !strings.Contains(name, ":") && !number
}

// Public is a client for providers that strangers name. It looks at the address
// of every connection it is about to open, and not at a name before: that may
// lead somewhere else a moment later.
func Public() *http.Client { return over(outside()) }

var outside = sync.OnceValue(func() *http.Transport {
	d := *dialer
	d.ControlContext = func(_ context.Context, _, address string, _ syscall.RawConn) error {
		at, err := netip.ParseAddrPort(address)
		if err != nil || !(isPublic(at.Addr()) || isHere(address)) {
			return errors.New(Inside)
		}
		return nil
	}
	t := transport(nil)
	// A proxy would look the names up itself.
	t.Proxy, t.DialContext = nil, d.DialContext
	return t
})

// Of all IPv6 only what is given out to networks: so loopback, link-local, own
// networks and IPv4 in other clothes are out.
var given = netip.MustParsePrefix("2000::/3")

var special = func() (all []netip.Prefix) {
	for _, net := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
		"192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
		// Teredo and its neighbours, 6to4, and the addresses for examples.
		"2001::/23", "2002::/16", "2001:db8::/32", "3fff::/20",
	} {
		all = append(all, netip.MustParsePrefix(net))
	}
	return all
}()

// isPublic says whether an address belongs to the internet, and to nobody's own
// network or computer.
func isPublic(ip netip.Addr) bool {
	for _, net := range special {
		if net.Contains(ip) {
			return false
		}
	}
	return ip.Is4() || given.Contains(ip)
}

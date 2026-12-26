package idpkit

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

// line is the one that a program needs: where idp is, how to recognise it, and,
// if wanted, a pairing key that works once
// (specs/012-pairing/contracts/http.md in jean/idp).
type line struct {
	// Issuer is idp's name, as it stands in all tokens.
	Issuer string
	// At is where programs ask.
	At string
	// CA holds SHA-256 of the certificates of idp's own CA: one, and the next
	// while it is changed. None on this machine.
	CA []([sha256.Size]byte)
	// Key is the pairing key, or empty.
	Key Secret
}

// WrongLine is the error for a line that cannot be read, and for no other
// trouble with it.
type WrongLine struct {
	// Says is which part is wrong, without its content.
	Says string
}

func (w *WrongLine) Error() string { return "the line: " + w.Says }

func wrongLine(format string, args ...any) error {
	return &WrongLine{fmt.Sprintf(format, args...)}
}

// origin is what of an address says whose it is.
func origin(u *url.URL) string {
	host := strings.ToLower(u.Host)
	if port := map[string]string{"https": ":443", "http": ":80"}[u.Scheme]; port != "" {
		host = strings.TrimSuffix(host, port)
	}
	return u.Scheme + "://" + host
}

// place is a name with or without a port, and nothing else.
func place(value string) (string, bool) {
	u, err := url.Parse("https://" + value)
	if err != nil || u.Hostname() == "" || u.Host != value || strings.HasSuffix(value, ":") {
		return "", false
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return "", false
		}
	}
	return origin(u), true
}

func isKey(value string) bool {
	strange := strings.ContainsFunc(value, func(c rune) bool {
		return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_'
	})
	return strings.HasPrefix(value, "idpp_") && len(value) >= 20 && len(value) <= 200 && !strange
}

// readLine names in its error the part that is wrong and never its content.
func readLine(text string) (line, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return line{}, wrongLine("it is empty")
	}
	address, parts, _ := strings.Cut(text, "#")
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return line{}, wrongLine("it does not begin with an address")
	}
	if !web.Safe(u) {
		return line{}, wrongLine("it needs https (http only on this machine)")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.User != nil {
		return line{}, wrongLine("only the address of idp stands before #")
	}
	here := u.Scheme == "http"
	if parts == "" && !here {
		return line{}, wrongLine("nothing stands behind #; copy it whole, and in a shell put it in quotes")
	}
	l := line{Issuer: origin(u)}
	for part := range strings.SplitSeq(parts, "&") {
		if part == "" {
			continue
		}
		name, value, _ := strings.Cut(part, "=")
		if plain, err := url.QueryUnescape(value); err == nil {
			value = plain
		}
		switch name {
		case "at":
			at, ok := place(value)
			switch {
			case !ok:
				return line{}, wrongLine("at is no name with a port")
			case l.At != "":
				return line{}, wrongLine("at stands there twice")
			}
			l.At = at
		case "ca":
			print, err := base64.RawURLEncoding.Strict().DecodeString(value)
			switch {
			case err != nil || len(print) != sha256.Size:
				return line{}, wrongLine("ca is no fingerprint")
			case len(l.CA) == 2:
				return line{}, wrongLine("ca stands there more than twice")
			}
			l.CA = append(l.CA, [sha256.Size]byte(print))
		case "key":
			switch {
			case !isKey(value):
				return line{}, wrongLine("key is no pairing key")
			case l.Key != "":
				return line{}, wrongLine("key stands there twice")
			}
			l.Key = Secret(value)
		default:
			return line{}, wrongLine("this kit does not know %q", web.Clean(name))
		}
	}
	switch {
	case here && (l.At != "" || len(l.CA) > 0):
		return line{}, wrongLine("with http there is only key behind #")
	case here:
		l.At = l.Issuer
	case l.At == "":
		return line{}, wrongLine("at is missing")
	case len(l.CA) == 0:
		return line{}, wrongLine("ca is missing; without it nobody knows whether it is idp that answers")
	}
	return l, nil
}

// keptLine is one that the kit wrote itself: if it is wrong, the store is.
func keptLine(text string) (line, error) {
	l, err := readLine(text)
	if err != nil {
		return line{}, storeError(err)
	}
	return l, nil
}

// write gives the line again, with the pairing key only if it is still needed.
func (l line) write(withKey bool) string {
	var parts []string
	if len(l.CA) > 0 {
		parts = append(parts, "at="+strings.TrimPrefix(l.At, "https://"))
	}
	for _, print := range l.CA {
		parts = append(parts, "ca="+base64.RawURLEncoding.EncodeToString(print[:]))
	}
	if withKey && l.Key != "" {
		parts = append(parts, "key="+string(l.Key))
	}
	return l.Issuer + "/#" + strings.Join(parts, "&")
}

// mark says which pairing key it was, without being one.
func (l line) mark() string {
	if l.Key == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(l.Key))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// sameWay: the same place, recognised in the same way.
func (l line) sameWay(other line) bool {
	return l.write(false) == other.write(false)
}

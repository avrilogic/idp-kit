// Package token is how a key of idp is written: idpk_<id>_<secret><check>
// (specs/006-machines-and-agents/contracts/http.md in jean/idp).
package token

import (
	"encoding/base32"
	"encoding/binary"
	"hash/crc32"
	"slices"
	"strings"
)

// Sort is what a text is good for. One is never taken for another.
type Sort string

const (
	// Key was made by hand.
	Key Sort = "idpk"
	// Access is what an app that connected itself brings.
	Access Sort = "idpa"
	// Refresh is what it fetches the next one with. It is good at idp alone.
	Refresh Sort = "idpr"
)

const (
	id     = 32 // hex digits
	secret = 52 // 32 bytes, five bits to a letter
	check  = 7  // the four bytes of the sum
	length = 4 + 1 + id + 1 + secret + check
)

// letters are those of RFC 4648, small and without =.
var letters = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func sum(text string) string {
	return letters.EncodeToString(binary.BigEndian.AppendUint32(nil, crc32.ChecksumIEEE([]byte(text))))
}

// Write is for the idp of the tests.
func Write(sort Sort, id string, secret [32]byte) string {
	text := string(sort) + "_" + id + "_" + letters.EncodeToString(secret[:])
	return text + sum(text)
}

// Claims says whether a text begins like one of these. If not, it is somebody
// else's.
func Claims(text string) bool {
	sort, _, found := strings.Cut(text, "_")
	return found && slices.Contains([]Sort{Key, Access, Refresh}, Sort(sort))
}

// Read is what it is, and of which key. Not ok: idp never wrote this.
func Read(text string) (sort Sort, of string, ok bool) {
	if len(text) != length || !Claims(text) || text[5+id] != '_' {
		return "", "", false
	}
	of = text[5 : 5+id]
	strange := strings.ContainsFunc(of, func(c rune) bool { return (c < '0' || c > '9') && (c < 'a' || c > 'f') })
	if rest, last := text[:length-check], text[length-check:]; strange || sum(rest) != last {
		return "", "", false
	}
	return Sort(text[:4]), of, true
}

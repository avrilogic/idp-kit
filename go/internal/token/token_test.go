package token

import (
	"hash/crc32"
	"strings"
	"testing"
)

func TestAsOthersWriteIt(t *testing.T) {
	// RFC 4648, 10, and the check value of CRC-32/ISO-HDLC.
	if letters.EncodeToString([]byte("foob")) != "mzxw6yq" || crc32.ChecksumIEEE([]byte("123456789")) != 0xCBF43926 {
		t.Error("another alphabet, or another sum")
	}
}

func TestWhatIsWrittenIsRead(t *testing.T) {
	const of = "0193b2c4d5e67f8091a2b3c4d5e6f701"
	for _, sort := range []Sort{Key, Access, Refresh} {
		if got, id, ok := Read(Write(sort, of, [32]byte{7})); got != sort || id != of || !ok {
			t.Error(got, id, ok)
		}
	}
	text := Write(Key, of, [32]byte{7})
	for _, bad := range []string{
		"", "idpk_", text[1:], text[:len(text)-1], text + "a", strings.Replace(text, "idpk", "idpr", 1),
		strings.ToUpper(text), strings.Replace(text, "0193", "0194", 1), Write("idpx", of, [32]byte{7}),
		Write(Key, strings.ToUpper(of), [32]byte{7}), strings.Repeat("é", 48) + "a",
	} {
		if _, _, ok := Read(bad); ok {
			t.Errorf("%s is read", bad)
		}
	}
}

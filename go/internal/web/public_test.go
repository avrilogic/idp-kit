package web

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"
)

func TestWhoseAddresses(t *testing.T) {
	raw, err := os.ReadFile("../../../cases/addresses.json")
	if err != nil {
		t.Fatal(err)
	}
	var all []struct {
		Address netip.Addr
		Public  bool
	}
	if err := json.Unmarshal(raw, &all); err != nil || len(all) == 0 {
		t.Fatalf("%d cases, %v", len(all), err)
	}
	for _, c := range all {
		if got := isPublic(c.Address); got != c.Public {
			t.Errorf("%s: %t", c.Address, got)
		}
	}
}

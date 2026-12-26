package idpkit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"code.jeanavril.com/jean/idp-kit/go/internal/web"
)

func TestLines(t *testing.T) {
	raw, err := os.ReadFile("../cases/line.json")
	if err != nil {
		t.Fatal(err)
	}
	var all []struct {
		Name, Line, Issuer, At, Wrong string
		Key                           bool
	}
	if err := json.Unmarshal(raw, &all); err != nil || len(all) == 0 {
		t.Fatal(err)
	}
	for _, c := range all {
		l, err := readLine(c.Line)
		if err != nil || c.Wrong != "" {
			if _, wrong := errors.AsType[*WrongLine](err); !wrong || err.Error() != c.Wrong {
				t.Errorf("%s: %v, want %s", c.Name, err, c.Wrong)
			}
			continue
		}
		if l.Issuer != c.Issuer || l.At != c.At || (l.Key != "") != c.Key {
			t.Errorf("%s: %+v", c.Name, l)
		}
		if again, err := readLine(l.write(true)); err != nil || !reflect.DeepEqual(again, l) {
			t.Errorf("%s: it comes back as %+v, %v", c.Name, again, err)
		}
		if said := l.write(false) + fmt.Sprintf("%v %+v %#v", l, l, l); strings.Contains(said, "idpp_") {
			t.Errorf("%s: %s", c.Name, said)
		}
	}
}

func TestTheOwnKeyShowsOnlyItsPublicHalf(t *testing.T) {
	key, err := web.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	again, err := web.ReadKey(key.Text())
	if err != nil || !reflect.DeepEqual(key.Public(), again.Public()) {
		t.Errorf("it comes back as another one, %v", err)
	}
	raw, _ := key.Public().MarshalJSON()
	var public map[string]string
	if err := json.Unmarshal(raw, &public); err != nil || len(public) != 4 || public["d"] != "" {
		t.Errorf("%s, %v", raw, err)
	}
	way := &web.Way{At: "https://idp.internal", ID: "service", Key: key, Secret: "geheim"}
	if said := fmt.Sprintf("%v %+v %#v %v %#v", key, key, key, way, way); strings.Contains(said, key.Text()) || strings.Contains(said, "geheim") {
		t.Error(said)
	}
	for _, text := range []string{"geheim", ""} {
		if _, err := web.ReadKey(text); err == nil {
			t.Errorf("%q is a key", text)
		}
	}
}

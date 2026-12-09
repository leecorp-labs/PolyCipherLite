package passrule_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/passrule"
)

func TestCheck(t *testing.T) {
	cases := []struct {
		pass string
		min  int
		want error
	}{
		{strings.Repeat("a", 23), passrule.MinServer, passrule.ErrTooShort},
		{strings.Repeat("a", 24), passrule.MinServer, nil},
		{strings.Repeat("ç", 16), passrule.MinUser, nil},                  // characters, not bytes (32 bytes)
		{strings.Repeat("ç", 12), passrule.MinUser, passrule.ErrTooShort}, // 24 bytes, 12 characters
		{"um dois três quatro cinco", passrule.MinServer, nil},            // spaces and accents allowed
		{strings.Repeat("a", 512), passrule.MinUser, nil},
		{strings.Repeat("a", 513), passrule.MinUser, passrule.ErrTooLong},
	}
	for _, c := range cases {
		if err := passrule.Check([]byte(c.pass), c.min); !errors.Is(err, c.want) && (err != nil || c.want != nil) {
			t.Errorf("%d chars, min %d: %v, want %v", len([]rune(c.pass)), c.min, err, c.want)
		}
	}
}

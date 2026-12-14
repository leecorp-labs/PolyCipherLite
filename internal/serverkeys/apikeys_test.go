package serverkeys_test

import (
	"errors"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
)

// TestAPIKeyTokenAndDates (D47): tokens are parsed strictly; a key is
// valid until it expires or is revoked.
func TestAPIKeyTokenAndDates(t *testing.T) {
	for _, bad := range []string{"", "pclk_", "pclk_0123456789abcdef", "pclk_XYZ_abc", "token", "pclk_0123456789abcdef_short"} {
		if _, _, err := serverkeys.ParseToken(bad); !errors.Is(err, serverkeys.ErrAPIKeyFormat) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	k := serverkeys.APIKey{Expires: now.Add(time.Hour).Format(time.RFC3339)}
	if !k.Valid(now) || k.Valid(now.Add(2*time.Hour)) {
		t.Fatal("expiry not respected")
	}
	if (serverkeys.APIKey{}).Valid(now) != true || (serverkeys.APIKey{Revoked: true}).Valid(now) {
		t.Fatal("never-expiring or revoked key")
	}
}

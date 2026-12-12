package setup_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/passrule"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/setup"
)

var cost = keyring.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}

const (
	unseal = "unseal passphrase of 24 chars"
	adminP = "admin passphrase 01"
)

func newInstance(t *testing.T) *setup.Instance {
	t.Helper()
	dir := t.TempDir()
	return &setup.Instance{KeyringFile: filepath.Join(dir, "server.keyring"), UsersDir: filepath.Join(dir, "users"),
		FilePurposes: []string{"file:app", "file:sales"}, Cost: &cost}
}

// TestCreate (ARCHITECTURE D40): the server keyring opens only with the
// unseal passphrase, holds the database keys and is sealed for good; the
// administrator opens with its own passphrase and has every grant.
func TestCreate(t *testing.T) {
	i := newInstance(t)
	if !i.Needed() {
		t.Fatal("an empty instance needs setup")
	}
	if err := i.Create([]byte(unseal), []byte("admin"), []byte(adminP)); err != nil {
		t.Fatal(err)
	}
	if i.Needed() {
		t.Fatal("setup still needed")
	}
	ring := checkServerKeyring(t, i)
	checkAdmin(t, i, ring)
}

// checkServerKeyring opens the server keyring with the unseal passphrase and
// checks its purposes and its seal mark.
func checkServerKeyring(t *testing.T, i *setup.Instance) *keyring.Keyring {
	t.Helper()
	sealed, _ := os.ReadFile(i.KeyringFile)
	ring, err := keyring.OpenWithPassphrase(sealed, []byte(unseal))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"file:app", "file:sales", serverkeys.PepperPurpose, serverkeys.SealedPurpose}
	if got := ring.Purposes(); !slices.Equal(got, want) {
		t.Fatalf("purposes %v", got)
	}
	if _, err := os.Stat(serverkeys.MarkerFile(i.KeyringFile)); err != nil {
		t.Fatalf("no seal marker: %v", err)
	}
	return ring
}

// checkAdmin opens the administrator keyring and grants.
func checkAdmin(t *testing.T, i *setup.Instance, ring *keyring.Keyring) {
	t.Helper()
	pepper, _ := serverkeys.Pepper(ring)
	kpath, _ := serverkeys.UserFile(i.UsersDir, "admin")
	user, _ := os.ReadFile(kpath)
	if _, err := keyring.OpenWithPassphrase(user, []byte(adminP), keyring.WithPepper(pepper)); err != nil {
		t.Fatalf("admin keyring: %v", err)
	}
	gkey, _ := serverkeys.GrantsKey(ring)
	gpath, _ := serverkeys.GrantsFile(i.UsersDir, "admin")
	raw, _ := os.ReadFile(gpath)
	g, err := serverkeys.OpenGrants(gkey, "admin", raw)
	if err != nil || !g.Admin || !g.SQL || !g.QueryAdmin || !g.CreateTables || len(g.PublicKey) == 0 {
		t.Fatalf("grants %+v %v", g, err)
	}
}

// TestCreateOnce: a second setup, even at the same moment, is refused.
func TestCreateOnce(t *testing.T) {
	i := newInstance(t)
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for n := range errs {
		wg.Go(func() { errs[n] = i.Create([]byte(unseal), []byte("admin"), []byte(adminP)) })
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, setup.ErrDone):
			t.Fatal(err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d setups succeeded", ok)
	}
}

// TestCreateRefusals: weak passphrases and bad names change nothing.
func TestCreateRefusals(t *testing.T) {
	i := newInstance(t)
	for name, try := range map[string][3]string{
		"short unseal": {"short", "admin", adminP},
		"short admin":  {unseal, "admin", "short"},
		"bad name":     {unseal, "../root", adminP},
	} {
		err := i.Create([]byte(try[0]), []byte(try[1]), []byte(try[2]))
		if !errors.Is(err, passrule.ErrTooShort) && !errors.Is(err, serverkeys.ErrUserName) {
			t.Errorf("%s: %v", name, err)
		}
		if !i.Needed() {
			t.Fatalf("%s: setup no longer needed", name)
		}
	}
	if entries, _ := os.ReadDir(i.UsersDir); len(entries) != 0 {
		t.Fatalf("files left behind: %v", entries)
	}
}

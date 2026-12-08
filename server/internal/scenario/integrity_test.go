package scenario_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// Question 4: with damaged data, is integrity kept? The damage is detected,
// never served as data: a changed byte in the file stops the opening or the
// read, a value moved to another row fails to decrypt, and the backup made
// with pclite brings the database back, re-anchored.
func TestDamageIsDetectedAndBackupRestores(t *testing.T) {
	s := seeded(t)
	s.close()
	common := []string{"--keyring", s.keyring, "--purpose", "file:app", "--db", s.db}
	backup := filepath.Join(s.dir, "app.bak")
	s.must(t, []string{serverPass}, append([]string{"backup", "--out", backup}, common...)...)
	s.must(t, []string{serverPass}, append([]string{"anchor"}, common...)...)
	s.cfg.AnchorFile = s.db + ".anchor"

	flip(t, s.db, 4096+200)
	if err := s.start(t); err == nil {
		t.Fatal("damaged database opened")
	}
	// In place the damaged page stops the restore; --replace sets the
	// damaged files aside and restores into a new database.
	if code, out := s.pclite(t, []string{serverPass}, append([]string{"restore", "--from", backup}, common...)...); code != 1 || !strings.Contains(out, "--replace") {
		t.Fatalf("restore in place over damage: %d %s", code, out)
	}
	if out := s.must(t, []string{serverPass}, append([]string{"restore", "--replace", "--from", backup}, common...)...); !strings.Contains(out, "kept as") {
		t.Fatalf("restore --replace: %s", out)
	}
	if matches, _ := filepath.Glob(s.db + ".damaged-*"); len(matches) == 0 {
		t.Fatal("damaged file not kept")
	}
	if err := s.start(t); err != nil {
		t.Fatalf("restored database refused: %v", err)
	}
	alice := s.login(t, "alice")
	if out := s.expect(t, req{"GET", "/v1/tables/users/rows/u2", alice, ""}, 200, ""); fmt.Sprint(out["salary"]) != "7000" {
		t.Fatalf("after restore: %v", out)
	}
	moveValue(t, s)
	s.expect(t, req{"GET", "/v1/tables/users/rows/u1", alice, ""}, 500, "integrity")
}

func flip(t *testing.T, path string, off int64) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil || int64(len(raw)) <= off {
		t.Fatalf("file too small: %d %v", len(raw), err)
	}
	raw[off] ^= 0x40
	write(t, path, raw)
}

// moveValue copies the sealed salary of u2 over u1 with plain SQL, as an
// attacker with the file key but not the column key would.
func moveValue(t *testing.T, s *site) {
	t.Helper()
	sealed, _ := os.ReadFile(s.keyring)
	r, err := keyring.OpenWithPassphrase(sealed, []byte(serverPass))
	if err != nil {
		t.Fatal(err)
	}
	db := openFile(t, r, s.db)
	if _, err := db.Exec(`UPDATE users SET salary = (SELECT salary FROM users WHERE id = 'u2') WHERE id = 'u1'`); err != nil {
		t.Fatal(err)
	}
}

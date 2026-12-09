package scenario_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/ncruces/go-sqlite3/driver"
)

// Question 1: does the administrator recover all the data? Only with the
// server keyring passphrase: then yes, through a user created with every
// key, or offline through the library. The unseal socket alone gives no data
// (its ops are status, unseal, seal, enable, unblock and revoke).
func TestAdminWithPassphraseRecoversEverything(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "auditor", "users,notes", "users:read,notes:read,sql")
	auditor := s.login(t, "auditor")
	code, out := s.call(t, "POST", "/v1/sql", auditor, `{"query":"SELECT u.id, u.email, u.salary FROM users u ORDER BY u.id"}`)
	if code != 200 || fmt.Sprint(out["rows"]) != "[[u1 ana@example.com 5000] [u2 bia@example.com 7000]]" {
		t.Fatalf("auditor console: %d %v", code, out)
	}
	s.close()

	// Offline, with the database file and the server keyring.
	sealed, _ := os.ReadFile(s.keyring)
	r, err := keyring.OpenWithPassphrase(sealed, []byte(serverPass))
	if err != nil {
		t.Fatal(err)
	}
	db := openFile(t, r, s.db)
	p, _ := policy.ParseJSON([]byte(policyJSON))
	d, _ := policy.New(db, p, r)
	if row, err := d.Get(context.Background(), "notes", "n1"); err != nil || row["body"] != "segredo da nota" {
		t.Fatalf("offline read: %v %v", row, err)
	}
	if _, err := keyring.OpenWithPassphrase(sealed, []byte("guess")); !errors.Is(err, keyring.ErrWrongKey) {
		t.Fatalf("server keyring opened without its passphrase: %v", err)
	}
}

func openFile(t *testing.T, r *keyring.Keyring, path string) *sql.DB {
	t.Helper()
	name := "scenario-" + filepath.Base(t.TempDir())
	if err := aeadvfs.Register(name, r, "file:app"); err != nil {
		t.Fatal(err)
	}
	db, err := aeadvfs.Open(path, name, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// Question 2: does pclite alone recover the data? With the server keyring
// passphrase it opens the file layer (backup, export, verify), but sealed
// column values stay sealed even in a plaintext export: pclite has no
// command that decrypts them. Plain columns come out in clear.
func TestPcliteOpensTheFileButNotTheValues(t *testing.T) {
	s := seeded(t)
	s.close()
	plain := filepath.Join(s.dir, "plain.db")
	common := []string{"--keyring", s.keyring, "--purpose", "file:app", "--db", s.db}
	if code, out := s.pclite(t, []string{serverPass}, append([]string{"export", "--out", plain, "--insecure-plaintext"}, common...)...); code != 0 {
		t.Fatalf("export: %s", out)
	}
	raw, _ := os.ReadFile(plain)
	for _, secret := range []string{"ana@example.com", "segredo da nota"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("sealed value %q in the plaintext export", secret)
		}
	}
	db, err := driver.Open("file:" + plain)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var nick string
	var email []byte
	if err := db.QueryRow(`SELECT nickname, email FROM users WHERE id = 'u1'`).Scan(&nick, &email); err != nil || nick != "ana" || bytes.Contains(email, []byte("ana@")) {
		t.Fatalf("plain export: %q %q %v", nick, email, err)
	}
	if code, _ := s.pclite(t, []string{"wrong"}, append([]string{"verify"}, common...)...); code == 0 {
		t.Error("pclite opened the database with a wrong passphrase")
	}
}

// Question 3: does a user with some grants recover more than them? No:
// roles limit the tables, keys limit the columns, and the user keyring file
// is useless offline without the instance pepper; even with it, it holds
// neither the file key nor other keys.
func TestUserGetsOnlyTheirGrantsAndKeys(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "bob", "users:email", "users:read,sql")
	bob := s.login(t, "bob")
	if out := s.expect(t, req{"GET", "/v1/tables/users/rows/u1?columns=email,nickname", bob, ""}, 200, ""); out["email"] != "ana@example.com" {
		t.Fatalf("own key: %v", out)
	}
	s.expect(t, req{"GET", "/v1/tables/users/rows/u1?columns=salary", bob, ""}, 403, "no_key")
	s.expect(t, req{"GET", "/v1/tables/notes/rows/n1", bob, ""}, 403, "forbidden")
	out := s.expect(t, req{"POST", "/v1/sql", bob, `{"query":"SELECT id, salary FROM users WHERE id = 'u1'"}`}, 200, "")
	if fmt.Sprint(out["rows"]) != "[[u1 map[encrypted:true]]]" {
		t.Fatalf("console salary: %v", out)
	}
	s.expect(t, req{"POST", "/v1/sql", bob, `{"query":"SELECT body FROM notes"}`}, 400, "sql_denied")
	checkStolenUserKeyring(t, s)
}

func checkStolenUserKeyring(t *testing.T, s *site) {
	t.Helper()
	path, _ := serverkeys.UserFile(s.users, "bob")
	sealed, _ := os.ReadFile(path)
	if _, err := keyring.OpenWithPassphrase(sealed, []byte("bob passphrase 0001")); err == nil {
		t.Fatal("user keyring opened without the pepper")
	}
	server, _ := os.ReadFile(s.keyring)
	r, _ := keyring.OpenWithPassphrase(server, []byte(serverPass))
	pepper, _ := serverkeys.Pepper(r)
	u, err := keyring.OpenWithPassphrase(sealed, []byte("bob passphrase 0001"), keyring.WithPepper(pepper))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(u.Purposes(), ","); got != serverkeys.UserKeyPurpose {
		t.Errorf("user keyring holds %s", got)
	}
	gkey, _ := serverkeys.GrantsKey(r)
	epath, _ := serverkeys.EnvelopeFile(s.users, "bob")
	data, _ := os.ReadFile(epath)
	keys, err := serverkeys.OpenEnvelope(u, gkey, "bob", data)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(keys.Purposes(), ","); got != "column:users.email" {
		t.Errorf("user envelope holds %s", got)
	}
	if err := aeadvfs.Register("scenario-bob", keys, "file:app"); !errors.Is(err, keyring.ErrUnknownPurpose) {
		t.Errorf("user keys open the file: %v", err)
	}
}

package cli_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/internal/cli"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/locales"
)

const adminPass = "admin passphrase for the tests" // at least passrule.MinServer

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

// tool runs pclite commands with scripted passphrases.
type tool struct {
	t          *testing.T
	dir        string
	lang       string
	out, err   bytes.Buffer
	audit      bytes.Buffer
	passphrase []string
}

func newTool(t *testing.T) *tool { return &tool{t: t, dir: t.TempDir(), lang: "en"} }

func (x *tool) path(name string) string { return filepath.Join(x.dir, name) }

// run executes one command, feeding pass in order to the prompts.
func (x *tool) run(pass []string, args ...string) int {
	x.t.Helper()
	msg, err := locales.Load(x.lang)
	if err != nil {
		x.t.Fatal(err)
	}
	x.out.Reset()
	x.err.Reset()
	x.passphrase = pass
	env := cli.Env{
		Out: &x.out, Err: &x.err, Msg: msg,
		ReadPass: func(string, int) ([]byte, error) {
			if len(x.passphrase) == 0 {
				return nil, cli.ErrNoTerminal
			}
			p := x.passphrase[0]
			x.passphrase = x.passphrase[1:]
			return []byte(p), nil
		},
		OpenAudit: func(string) (io.WriteCloser, error) { return nopCloser{&x.audit}, nil },
	}
	return cli.Run(context.Background(), args, env)
}

func (x *tool) mustRun(pass []string, args ...string) {
	x.t.Helper()
	if code := x.run(pass, args...); code != 0 {
		x.t.Fatalf("%v: exit %d: %s", args, code, x.err.String())
	}
}

// adminKeyring creates the keyring file with a key for each purpose.
func (x *tool) adminKeyring(purposes ...string) string {
	x.t.Helper()
	kr := x.path("admin.keyring")
	x.mustRun([]string{adminPass, adminPass}, "keyring", "init", "--keyring", kr)
	for _, p := range purposes {
		x.mustRun([]string{adminPass}, "keyring", "rotate", "--keyring", kr, "--purpose", p)
	}
	return kr
}

// openDB opens the database through the library with the keyring file.
func (x *tool) openDB(kr, purpose, path string) *sql.DB {
	x.t.Helper()
	sealed, err := os.ReadFile(kr)
	if err != nil {
		x.t.Fatal(err)
	}
	r, err := keyring.OpenWithPassphrase(sealed, []byte(adminPass))
	if err != nil {
		x.t.Fatal(err)
	}
	name := "cli-test-" + filepath.Base(x.dir) + "-" + strings.ReplaceAll(purpose, ":", "-") + "-" + filepath.Base(path)
	if err := aeadvfs.Register(name, r, purpose); err != nil {
		x.t.Fatal(err)
	}
	db, err := aeadvfs.Open(path, name, nil)
	if err != nil {
		x.t.Fatal(err)
	}
	x.t.Cleanup(func() { _ = db.Close() })
	return db
}

func exec(t *testing.T, db *sql.DB, q string) {
	t.Helper()
	if _, err := db.Exec(q); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func count(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM t`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// auditRecords decodes the JSON lines written to the audit log.
func (x *tool) auditRecords() []map[string]any {
	x.t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(x.audit.String()), "\n") {
		var r map[string]any
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			x.t.Fatalf("audit line %q: %v", line, err)
		}
		out = append(out, r)
	}
	return out
}

func hasRecord(records []map[string]any, event, severity string) bool {
	for _, r := range records {
		if r["event"] == event && r["severity"] == severity {
			return true
		}
	}
	return false
}

func TestKeyringCommands(t *testing.T) {
	x := newTool(t)
	kr := x.adminKeyring("file:app", "column:users.email")
	if !strings.Contains(x.out.String(), "column:users.email now uses key 1") {
		t.Fatalf("rotate output: %q", x.out.String())
	}
	if code := x.run([]string{adminPass, adminPass}, "keyring", "init", "--keyring", kr); code != 1 || !strings.Contains(x.err.String(), "already exists") {
		t.Fatalf("init over an existing keyring: exit %d %q", code, x.err.String())
	}
	user := x.path("user.keyring")
	x.mustRun([]string{adminPass, "user passphrase 0001", "user passphrase 0001"}, "keyring", "share", "--keyring", kr, "--purpose", "column:users.email", "--out", user)
	sealed, _ := os.ReadFile(user)
	r, err := keyring.OpenWithPassphrase(sealed, []byte("user passphrase 0001"))
	if err != nil || len(r.Purposes()) != 1 {
		t.Fatalf("user keyring: %v %v", r, err)
	}
	if info, _ := os.Stat(user); info.Mode().Perm() != 0o600 {
		t.Fatalf("user keyring mode %v", info.Mode().Perm())
	}
	if !hasRecord(x.auditRecords(), "keyring.share", "info") {
		t.Fatal("share not audited")
	}
}

func TestPassphraseErrors(t *testing.T) {
	x := newTool(t)
	kr := x.adminKeyring("file:app")
	if code := x.run([]string{adminPass, adminPass + "!"}, "keyring", "init", "--keyring", x.path("other.keyring")); code != 1 || !strings.Contains(x.err.String(), "do not match") {
		t.Fatalf("mismatch: exit %d %q", code, x.err.String())
	}
	x.lang = "pt-BR"
	if code := x.run([]string{"wrong"}, "keyring", "rotate", "--keyring", kr, "--purpose", "file:x"); code != 1 || !strings.Contains(x.err.String(), "senha errada") {
		t.Fatalf("wrong passphrase: exit %d %q", code, x.err.String())
	}
	if !hasRecord(x.auditRecords(), "keyring.open", "security") {
		t.Fatal("failed open not audited as security")
	}
	if code := x.run(nil, "keyring", "rotate", "--keyring", kr, "--purpose", "file:x"); code != 1 || !strings.Contains(x.err.String(), "--passphrase-fd") {
		t.Fatalf("no terminal: exit %d %q", code, x.err.String())
	}
}

func TestUsageErrors(t *testing.T) {
	x := newTool(t)
	cases := map[string][]string{
		"no command":          nil,
		"unknown command":     {"frobnicate"},
		"missing option":      {"verify", "--keyring", "k"},
		"bad option":          {"verify", "--nope"},
		"conflicting options": {"export", "--keyring", "k", "--purpose", "p", "--db", "d", "--out", "o", "--insecure-plaintext", "--to-purpose", "q"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if code := x.run(nil, args...); code != 2 || !strings.Contains(x.err.String(), "usage: pclite") {
				t.Fatalf("exit %d: %q", code, x.err.String())
			}
		})
	}
}

// TestInterruptedRestoreMessage: a stale anchor with the marker of an
// interrupted restore says so, and still fails; the restore run again
// clears both. A finished restore leaves no marker.
func TestInterruptedRestoreMessage(t *testing.T) {
	x := newTool(t)
	kr := x.adminKeyring("file:app")
	dbPath := x.path("app.db")
	db := x.openDB(kr, "file:app", dbPath)
	exec(t, db, `CREATE TABLE t (v TEXT)`)
	common := []string{"--keyring", kr, "--purpose", "file:app", "--db", dbPath}
	x.mustRun([]string{adminPass}, append([]string{"anchor"}, common...)...)
	x.mustRun([]string{adminPass}, append([]string{"backup", "--out", x.path("b.db")}, common...)...)
	exec(t, db, `INSERT INTO t VALUES ('after the backup')`)
	x.mustRun([]string{adminPass}, append([]string{"restore", "--from", x.path("b.db")}, common...)...)
	if _, err := os.Stat(dbPath + ".anchor.restoring"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker left after a finished restore: %v", err)
	}
	// as if killed between the copy and the new anchor
	exec(t, db, `INSERT INTO t VALUES ('changed')`)
	if err := os.WriteFile(dbPath+".anchor.restoring", []byte("restore\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := x.run([]string{adminPass}, append([]string{"verify"}, common...)...); code != 1 || !strings.Contains(x.err.String(), "was interrupted") {
		t.Fatalf("verify: exit %d %q", code, x.err.String())
	}
	x.mustRun([]string{adminPass}, append([]string{"restore", "--from", x.path("b.db")}, common...)...)
	x.mustRun([]string{adminPass}, append([]string{"verify"}, common...)...)
	if _, err := os.Stat(dbPath + ".anchor.restoring"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("marker left after the restore ran again")
	}
}

// TestAnchorVerifyBackupRestore: anchor, detect a change, back up, restore.
func TestAnchorVerifyBackupRestore(t *testing.T) {
	x := newTool(t)
	kr := x.adminKeyring("file:app")
	dbPath := x.path("app.db")
	db := x.openDB(kr, "file:app", dbPath)
	exec(t, db, `CREATE TABLE t (v TEXT)`)
	exec(t, db, `INSERT INTO t VALUES ('a'), ('b')`)
	common := []string{"--keyring", kr, "--purpose", "file:app", "--db", dbPath}

	x.mustRun([]string{adminPass}, append([]string{"anchor"}, common...)...)
	x.mustRun([]string{adminPass}, append([]string{"verify"}, common...)...)
	x.mustRun([]string{adminPass}, append([]string{"backup", "--out", x.path("b.db")}, common...)...)

	exec(t, db, `DELETE FROM t`)
	if code := x.run([]string{adminPass}, append([]string{"verify"}, common...)...); code != 1 || !strings.Contains(x.err.String(), "rolled back or changed") {
		t.Fatalf("verify after a change: exit %d %q", code, x.err.String())
	}
	x.mustRun([]string{adminPass}, append([]string{"restore", "--from", x.path("b.db")}, common...)...)
	if n := count(t, db); n != 2 {
		t.Fatalf("rows after restore = %d", n)
	}
	x.mustRun([]string{adminPass}, append([]string{"verify"}, common...)...)
	records := x.auditRecords()
	if !hasRecord(records, "restore", "info") || !hasRecord(records, "verify", "security") {
		t.Fatalf("audit records: %v", records)
	}
}

// TestExportImport: re-key into another purpose, plaintext export with the
// two warnings and an insecure record, and import of a plain file.
func TestExportImport(t *testing.T) {
	x := newTool(t)
	kr := x.adminKeyring("file:app", "file:v2")
	dbPath := x.path("app.db")
	db := x.openDB(kr, "file:app", dbPath)
	exec(t, db, `CREATE TABLE t (v TEXT)`)
	exec(t, db, `INSERT INTO t VALUES ('a')`)
	common := []string{"--keyring", kr, "--purpose", "file:app", "--db", dbPath}

	x.mustRun([]string{adminPass}, append([]string{"export", "--out", x.path("v2.db"), "--to-purpose", "file:v2"}, common...)...)
	if n := count(t, x.openDB(kr, "file:v2", x.path("v2.db"))); n != 1 {
		t.Fatalf("re-keyed copy rows = %d", n)
	}

	plain := x.path("plain.db")
	x.mustRun([]string{adminPass}, append([]string{"export", "--out", plain, "--insecure-plaintext"}, common...)...)
	if !strings.Contains(x.err.String(), "no seal") || !strings.Contains(x.err.String(), "no key") ||
		strings.Index(x.err.String(), "no seal") > strings.Index(x.err.String(), "no key") {
		t.Fatalf("warnings: %q", x.err.String())
	}
	if !hasRecord(x.auditRecords(), "export", "security") {
		t.Fatal("plaintext export not audited as security")
	}

	exec(t, db, `DELETE FROM t`)
	x.mustRun([]string{adminPass}, append([]string{"import", "--from", plain, "--from-plaintext"}, common...)...)
	if n := count(t, db); n != 1 {
		t.Fatalf("rows after import = %d", n)
	}
	if _, err := os.Stat(dbPath + ".anchor"); err != nil {
		t.Fatalf("import did not write the anchor: %v", err)
	}
}

func TestMissingFileIsReported(t *testing.T) {
	x := newTool(t)
	if code := x.run([]string{adminPass}, "keyring", "rotate", "--keyring", x.path("none"), "--purpose", "file:app"); code != 1 || !strings.Contains(x.err.String(), "file not found") {
		t.Fatalf("exit %d %q", code, x.err.String())
	}
	if errors.Is(nil, os.ErrNotExist) {
		t.Fatal("unreachable")
	}
}

func TestPassfile(t *testing.T) {
	x := newTool(t)
	out := x.path("server.pass")
	x.mustRun([]string{"server passphrase for the tests", "server passphrase for the tests"}, "passfile", "--out", out)
	b, err := os.ReadFile(out)
	if err != nil || string(b) != "server passphrase for the tests" {
		t.Fatalf("content %q, %v", b, err)
	}
	if info, _ := os.Stat(out); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
	if code := x.run([]string{"a", "a"}, "passfile", "--out", out); code != 1 {
		t.Fatal("passfile overwrote an existing file")
	}
	if !hasRecord(x.auditRecords(), "passfile", "info") {
		t.Fatal("passfile not audited")
	}
}

// TestUserAdd (ARCHITECTURE D37): the user keyring holds only the user's
// private key and opens with the user's passphrase plus the pepper of the
// server keyring; the envelope holds the keys of the decrypt grants only.
func TestUserAdd(t *testing.T) {
	x := newTool(t)
	kr := x.adminKeyring("file:app", "server:pepper", "column:users.email", "column:users.salary")
	users := x.path("users")
	x.mustRun([]string{adminPass, "alice passphrase 0001", "alice passphrase 0001"}, "user", "add", "--keyring", kr,
		"--name", "alice", "--users", users, "--grant", "users:write,notes:read,decrypt:users:email,tables")
	sealed, err := os.ReadFile(filepath.Join(users, "alice.keyring"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keyring.OpenWithPassphrase(sealed, []byte("alice passphrase 0001")); !errors.Is(err, keyring.ErrPepperRequired) {
		t.Fatalf("user keyring without pepper: %v", err)
	}
	server, _ := keyring.OpenWithPassphrase(mustRead(t, kr), []byte(adminPass))
	pepper, err := serverkeys.Pepper(server)
	if err != nil {
		t.Fatal(err)
	}
	user, err := keyring.OpenWithPassphrase(sealed, []byte("alice passphrase 0001"), keyring.WithPepper(pepper))
	if err != nil || strings.Join(user.Purposes(), ",") != serverkeys.UserKeyPurpose {
		t.Fatalf("user keyring: %v %v", user, err)
	}
	checkUserFiles(t, server, user, users)
}

// checkUserFiles checks alice's grants and envelope.
func checkUserFiles(t *testing.T, server, user *keyring.Keyring, users string) {
	t.Helper()
	gkey, _ := serverkeys.GrantsKey(server)
	g, err := serverkeys.OpenGrants(gkey, "alice", mustRead(t, filepath.Join(users, "alice.grants")))
	if err != nil || !g.Allows("users", "write") || !g.Allows("notes", "read") || g.Allows("notes", "write") || !g.CreateTables {
		t.Fatalf("grants: %+v %v", g, err)
	}
	keys, err := serverkeys.OpenEnvelope(user, gkey, "alice", mustRead(t, filepath.Join(users, "alice.envelope")))
	if err != nil || strings.Join(keys.Purposes(), ",") != "column:users.email" {
		t.Fatalf("envelope: %v %v", keys, err)
	}
}

func TestUserAddRefusesBadInput(t *testing.T) {
	x := newTool(t)
	kr := x.adminKeyring("file:app", "server:pepper")
	users := x.path("users")
	if code := x.run(nil, "user", "add", "--keyring", kr, "--name", "../x", "--users", users); code != 2 {
		t.Fatalf("invalid name: exit %d %q", code, x.err.String())
	}
	if code := x.run(nil, "user", "add", "--keyring", kr, "--name", "bob", "--users", users, "--grant", "users:admin"); code != 2 {
		t.Fatalf("invalid grant: exit %d %q", code, x.err.String())
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestSealedBackup (ARCHITECTURE D25): with the seal enabled the backup uses
// the seal key, restores only with the sealed keyring, and nothing is
// exported in plaintext.
func TestSealedBackup(t *testing.T) {
	x := newTool(t)
	kr := x.adminKeyring("file:app", serverkeys.SealedPurpose)
	dbPath := x.path("app.db")
	db := x.openDB(kr, "file:app", dbPath)
	exec(t, db, `CREATE TABLE t (v TEXT)`)
	exec(t, db, `INSERT INTO t VALUES ('a'), ('b')`)
	common := []string{"--keyring", kr, "--purpose", "file:app", "--db", dbPath}
	backup := x.path("b.db")

	x.mustRun([]string{adminPass}, append([]string{"backup", "--out", backup}, common...)...)
	if !strings.Contains(x.out.String(), "seal key") {
		t.Fatalf("output: %s", x.out.String())
	}
	if _, err := os.Stat(backup + ".sealed"); err != nil {
		t.Fatalf("seal marker: %v", err)
	}
	if n := count(t, x.openDB(kr, serverkeys.SealedPurpose, backup)); n != 2 {
		t.Fatalf("backup under the seal key: %d rows", n)
	}

	exec(t, db, `DELETE FROM t`)
	x.mustRun([]string{adminPass}, append([]string{"restore", "--from", backup}, common...)...)
	if n := count(t, db); n != 2 {
		t.Fatalf("rows after restore = %d", n)
	}
	x.mustRun([]string{adminPass}, append([]string{"verify"}, common...)...)

	if code := x.run([]string{adminPass}, append([]string{"export", "--out", x.path("p.db"), "--insecure-plaintext"}, common...)...); code != 1 || !strings.Contains(x.err.String(), "plaintext export refused") {
		t.Fatalf("plaintext export with the seal: exit %d %q", code, x.err.String())
	}
	if !hasRecord(x.auditRecords(), "backup.sealed", "info") || !hasRecord(x.auditRecords(), "restore.sealed", "info") {
		t.Fatalf("audit: %v", x.auditRecords())
	}
}

// TestSealedBackupNeedsSeal: a keyring without the seal cannot restore a
// seal-key backup.
func TestSealedBackupNeedsSeal(t *testing.T) {
	x := newTool(t)
	kr := x.adminKeyring("file:app")
	backup := x.path("b.db")
	if err := os.WriteFile(backup, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backup+".sealed", []byte("server:sealed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, _ := aeadvfs.Anchor{}.MarshalText()
	if err := os.WriteFile(backup+".anchor", a, 0o600); err != nil {
		t.Fatal(err)
	}
	code := x.run([]string{adminPass}, "restore", "--from", backup, "--keyring", kr, "--purpose", "file:app", "--db", x.path("app.db"))
	if code != 1 || !strings.Contains(x.err.String(), "seal key") {
		t.Fatalf("exit %d %q", code, x.err.String())
	}
}

// TestRestoreReplaceDamaged: a damaged page stops the restore in place; with
// --replace the backup is checked, the damaged files are kept aside and the
// data comes back.
func TestRestoreReplaceDamaged(t *testing.T) {
	x := newTool(t)
	kr := x.adminKeyring("file:app")
	dbPath := x.path("app.db")
	db := x.openDB(kr, "file:app", dbPath)
	exec(t, db, `CREATE TABLE t (v TEXT)`)
	for i := range 50 {
		exec(t, db, fmt.Sprintf(`INSERT INTO t VALUES ('%s%d')`, strings.Repeat("x", 200), i))
	}
	_ = db.Close()
	common := []string{"--keyring", kr, "--purpose", "file:app", "--db", dbPath}
	x.mustRun([]string{adminPass}, append([]string{"backup", "--out", x.path("b.db")}, common...)...)
	raw, _ := os.ReadFile(dbPath)
	raw[4096+300] ^= 1
	if err := os.WriteFile(dbPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := x.run([]string{adminPass}, append([]string{"restore", "--from", x.path("b.db")}, common...)...); code != 1 || !strings.Contains(x.err.String(), "--replace") {
		t.Fatalf("in place: exit %d %q", code, x.err.String())
	}
	x.mustRun([]string{adminPass}, append([]string{"restore", "--replace", "--from", x.path("b.db")}, common...)...)
	if n := count(t, x.openDB(kr, "file:app", dbPath)); n != 50 {
		t.Fatalf("rows after replace = %d", n)
	}
	if kept, _ := filepath.Glob(dbPath + ".damaged-*"); len(kept) == 0 {
		t.Fatal("damaged file not kept")
	}
	checkAsideKept(t, x, common, raw)
}

// checkAsideKept: a recovery run again at once (a broken one, retried) sets
// the current files aside under a new name and never overwrites the damaged
// copy kept before.
func checkAsideKept(t *testing.T, x *tool, common []string, damaged []byte) {
	t.Helper()
	for range 2 {
		x.mustRun([]string{adminPass}, append([]string{"restore", "--replace", "--from", x.path("b.db")}, common...)...)
	}
	kept, _ := filepath.Glob(x.path("app.db") + ".damaged-*")
	found := 0
	for _, k := range kept {
		if got, _ := os.ReadFile(k); bytes.Equal(got, damaged) {
			found++
		}
	}
	if len(kept) < 3 || found != 1 {
		t.Fatalf("%d files aside, %d of them the damaged database", len(kept), found)
	}
}

// TestPassphraseLength: new passphrases need 24 characters for the server's
// secrets and 16 for users, at most 512; length counts characters.
func TestPassphraseLength(t *testing.T) {
	x := newTool(t)
	kr := x.path("k.keyring")
	short := "twenty-three characters" // 23
	if code := x.run([]string{short, short}, "keyring", "init", "--keyring", kr); code != 1 || !strings.Contains(x.err.String(), "too short") {
		t.Fatalf("server keyring with %d characters: exit %d %q", len(short), code, x.err.String())
	}
	if code := x.run([]string{short, short}, "passfile", "--out", x.path("p")); code != 1 {
		t.Fatalf("passfile with 23 characters: exit %d", code)
	}
	long := strings.Repeat("x", 513)
	if code := x.run([]string{long, long}, "keyring", "init", "--keyring", kr); code != 1 || !strings.Contains(x.err.String(), "too long") {
		t.Fatalf("513 characters: exit %d %q", code, x.err.String())
	}
	x.mustRun([]string{adminPass, adminPass}, "keyring", "init", "--keyring", kr)
	x.mustRun([]string{adminPass}, "keyring", "rotate", "--keyring", kr, "--purpose", "server:pepper")
	add := func(name, pass string) int {
		return x.run([]string{adminPass, pass, pass}, "user", "add", "--keyring", kr,
			"--name", name, "--users", x.path("users"))
	}
	if code := add("bob", "fifteen chars!!"); code != 1 { // 15
		t.Fatalf("user passphrase with 15 characters: exit %d", code)
	}
	if code := add("carl", "ççççççççççççççç ç"); code != 0 { // 17 characters, more bytes
		t.Fatalf("user passphrase with 17 accented characters: exit %d %q", code, x.err.String())
	}
}

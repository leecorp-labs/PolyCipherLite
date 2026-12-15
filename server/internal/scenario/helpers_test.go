package scenario_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/cli"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	rootlocales "github.com/leecorp-labs/PolyCipherLite/locales"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/admin"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/api"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/gate"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/instance"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/metrics"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/rotation"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/settings"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
	"github.com/leecorp-labs/PolyCipherLite/server/locales"
)

const (
	serverPass = "server passphrase"
	policyJSON = `{"Tables":[
	 {"Name":"users","RowKey":"id","Columns":[{"Name":"email","Encrypted":true,"Index":"email_idx"},{"Name":"salary","Encrypted":true},{"Name":"nickname"}]},
	 {"Name":"notes","RowKey":"id","Columns":[{"Name":"body","Encrypted":true}]}]}`
)

var purposes = []string{"file:app", serverkeys.PepperPurpose, "column:users.email", "column:users.salary", "column:notes.body"}

// site is a pclited instance on disk, as an operator sets it up.
type site struct {
	dir, keyring, passFile, db, policy, users string
	cfg                                       instance.Config
	h                                         http.Handler
	close                                     func()
	log                                       bytes.Buffer
	logMu                                     sync.Mutex        // guards log for lastAuditError
	rotation                                  rotation.Settings // zero = manual
}

func newSite(t *testing.T) *site {
	t.Helper()
	dir := t.TempDir()
	s := &site{dir: dir, keyring: filepath.Join(dir, "server.keyring"), passFile: filepath.Join(dir, "server.pass"),
		db: filepath.Join(dir, "app.db"), policy: filepath.Join(dir, "policy.json"), users: filepath.Join(dir, "users")}
	r := keyring.New()
	for _, p := range purposes {
		if _, err := r.Rotate(p); err != nil {
			t.Fatal(err)
		}
	}
	sealed, err := r.SealWithPassphrase([]byte(serverPass))
	if err != nil {
		t.Fatal(err)
	}
	r.Wipe()
	write(t, s.keyring, sealed)
	write(t, s.passFile, []byte(serverPass+"\n"))
	write(t, s.policy, []byte(policyJSON))
	s.cfg = instance.Config{KeyringFile: s.keyring, PassphraseFile: s.passFile, DBPath: s.db, DBPurpose: "file:app", PolicyFile: s.policy,
		Settings: state.Settings{Access: state.AccessSettings{SessionTTLSeconds: 3600, StrikeLimit: 5, StrikeWindowSeconds: 900, LoginPlaintext: true},
			Rotation: state.RotationSettings{IntervalSeconds: 3600, BudgetSeconds: 20, Batch: 100}}}
	return s
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// start opens the instance and serves the API, as pclited does.
func (s *site) start(t *testing.T) error {
	t.Helper()
	log := audit.New(logWriter{s})
	inst, err := instance.Open(context.Background(), s.cfg, log)
	if err != nil {
		return err
	}
	logins, err := auth.New(auth.Config{UsersDir: s.users, Pepper: inst.Pepper(), GrantsKey: inst.GrantsKey(), TTL: time.Hour, Audit: log, StrikeLimit: 5, Keys: inst.Keyring(), Roles: inst.Roles})
	if err != nil {
		_ = inst.Close()
		return err
	}
	users := &admin.Users{Dir: s.users, Ring: inst.Keyring(), GrantsKey: inst.GrantsKey(), Auth: logins, Roles: inst.Roles}
	rs := s.rotation
	if rs.Batch == 0 {
		rs = rotation.Settings{Batch: 100, Budget: 20 * time.Second}
	}
	rot := &rotation.Service{Tables: inst, Users: users, Audit: log, Settings: rs}
	if err := rot.Deliver(inst.StoredPurposes()); err != nil {
		return err
	}
	run, stop := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { defer close(stopped); rot.Run(run) }()
	plaintext := settings.Follow(inst, logins, rot)
	rt := &state.Runtime{LoginPlaintext: plaintext, Auth: logins, DB: inst.DB(), ReadDB: inst.ReadDB(), Policy: inst.Policy(), Writes: inst.Writes(), Tuning: inst, CreateDatabase: inst.AddDatabase, DropDatabase: inst.RemoveDatabase, Roles: inst, DefaultName: inst.MainName(), More: inst.Databases(),
		AddTable: inst.AddTable, Users: users, RotateTable: rot.Table, Reencrypt: rot.Reencrypt, PendingValues: rot.Pending}
	texts, _ := locales.Load()
	g := gate.New(func(context.Context, []byte) (*state.Runtime, error) { return rt, nil }, log, nil)
	if err := g.Unseal(context.Background(), []byte("test"), "test", ""); err != nil {
		stop()
		return err
	}
	reg := metrics.New()
	log.Observe(reg.Audit)
	s.h = api.New(api.Options{Texts: texts, Lang: "en", Audit: log, LoginPlaintext: true, Current: g.Current, Gate: g, Metrics: reg, DataDir: s.dir})
	s.close = func() { stop(); <-stopped; logins.Close(); _ = inst.Close() }
	t.Cleanup(s.close)
	return nil
}

// pclite runs the command-line tool, answering the prompts with pass.
func (s *site) pclite(t *testing.T, pass []string, args ...string) (int, string) {
	t.Helper()
	msg, _ := rootlocales.Load("en")
	var out, errOut bytes.Buffer
	env := cli.Env{Out: &out, Err: &errOut, Msg: msg,
		ReadPass: func(string, int) ([]byte, error) {
			if len(pass) == 0 {
				return nil, cli.ErrNoTerminal
			}
			p := pass[0]
			pass = pass[1:]
			return []byte(p), nil
		},
		OpenAudit: func(string) (io.WriteCloser, error) { return nopCloser{io.Discard}, nil },
	}
	code := cli.Run(context.Background(), args, env)
	return code, out.String() + errOut.String()
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

// addUser creates a user with pclite user add (the operator holds the server
// keyring passphrase); decrypt lists the columns the user may open
// ("<table>" or "<table>:<column>", comma separated).
func (s *site) addUser(t *testing.T, name, decrypt, grant string) {
	t.Helper()
	for _, d := range strings.Split(decrypt, ",") {
		grant += ",decrypt:" + d
	}
	if code, out := s.pclite(t, []string{serverPass, name + " passphrase 0001", name + " passphrase 0001"}, "user", "add", "--keyring", s.keyring,
		"--name", name, "--users", s.users, "--grant", grant); code != 0 {
		t.Fatalf("user add %s: %s", name, out)
	}
}

// call sends one API request and decodes the JSON answer.
func (s *site) call(t *testing.T, method, path, token, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (s *site) login(t *testing.T, name string) string {
	t.Helper()
	code, out := s.call(t, "POST", "/v1/login", "", `{"user":"`+name+`","passphrase":"`+name+` passphrase 0001"}`)
	if code != 200 {
		t.Fatalf("login %s: %d %v", name, code, out)
	}
	return out["token"].(string)
}

func errCode(out map[string]any) string {
	e, _ := out["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

// seeded starts a site where alice (full access) wrote two users and a note.
func seeded(t *testing.T) *site {
	t.Helper()
	s := newSite(t)
	s.addUser(t, "alice", "users,notes", "users:write,notes:write")
	if err := s.start(t); err != nil {
		t.Fatal(err)
	}
	alice := s.login(t, "alice")
	for _, body := range []string{
		`{"id":"u1","email":"ana@example.com","salary":5000,"nickname":"ana"}`,
		`{"id":"u2","email":"bia@example.com","salary":7000,"nickname":"bia"}`,
	} {
		if code, out := s.call(t, "POST", "/v1/tables/users/rows", alice, body); code != 201 {
			t.Fatalf("insert: %d %v", code, out)
		}
	}
	if code, out := s.call(t, "POST", "/v1/tables/notes/rows", alice, `{"id":"n1","body":"segredo da nota"}`); code != 201 {
		t.Fatalf("note: %d %v", code, out)
	}
	return s
}

// req is one API request.
type req struct{ method, path, token, body string }

// expect sends r and checks the status and the error code ("" for
// success); it returns the answer.
func (s *site) expect(t *testing.T, r req, status int, code string) map[string]any {
	t.Helper()
	got, out := s.call(t, r.method, r.path, r.token, r.body)
	if got != status || errCode(out) != code {
		t.Fatalf("%s %s: %d %v; want %d %q", r.method, r.path, got, out, status, code)
	}
	return out
}

// must runs pclite and fails the test unless it succeeds.
func (s *site) must(t *testing.T, pass []string, args ...string) string {
	t.Helper()
	code, out := s.pclite(t, pass, args...)
	if code != 0 {
		t.Fatalf("pclite %v: %s", args, out)
	}
	return out
}

// lastAuditError returns the last audit record with an error, to tell why
// a request failed (read once the failure is seen).
func (s *site) lastAuditError() string {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	lines := strings.Split(s.log.String(), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.Contains(lines[i], `"error":`) {
			return lines[i]
		}
	}
	return "none"
}

// logWriter writes the audit log into s.log under s.logMu.
type logWriter struct{ s *site }

func (w logWriter) Write(p []byte) (int, error) {
	w.s.logMu.Lock()
	defer w.s.logMu.Unlock()
	return w.s.log.Write(p)
}

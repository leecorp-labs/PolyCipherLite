package instance_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/instance"
)

const pass = "server passphrase"

var fast = keyring.WithArgon2Params(keyring.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1})

// setup writes a server keyring holding purposes and its passphrase file.
func setup(t *testing.T, purposes ...string) instance.Config {
	t.Helper()
	dir := t.TempDir()
	r := keyring.New(fast)
	for _, p := range purposes {
		if _, err := r.Rotate(p); err != nil {
			t.Fatal(err)
		}
	}
	sealed, err := r.SealWithPassphrase([]byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	c := instance.Config{
		KeyringFile:    filepath.Join(dir, "server.keyring"),
		PassphraseFile: filepath.Join(dir, "server.pass"),
		DBPath:         filepath.Join(dir, "app.db"),
		DBPurpose:      "file:app",
	}
	write(t, c.KeyringFile, sealed)
	write(t, c.PassphraseFile, []byte(pass+"\n"))
	return c
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func open(c instance.Config) (*instance.Instance, *bytes.Buffer, error) {
	var log bytes.Buffer
	inst, err := instance.Open(context.Background(), c, audit.New(&log))
	return inst, &log, err
}

func TestOpen(t *testing.T) {
	c := setup(t, "file:app", instance.PepperPurpose)
	inst, log, err := open(c)
	if err != nil {
		t.Fatal(err)
	}
	if !inst.Ready() || len(inst.Pepper()) != keyring.MinPepperSize {
		t.Fatal("instance not ready or pepper missing")
	}
	if _, err := inst.DB().Exec(`CREATE TABLE t (v TEXT)`); err != nil {
		t.Fatal(err)
	}
	pepper := inst.Pepper()
	_ = inst.Close()
	if inst.Ready() {
		t.Fatal("closed instance reports ready")
	}
	again, _, err := open(c)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Close() }()
	if !bytes.Equal(again.Pepper(), pepper) {
		t.Fatal("pepper changed between openings")
	}
	if !bytes.Contains(log.Bytes(), []byte(`"event":"instance.open"`)) {
		t.Fatalf("opening not audited: %s", log)
	}
}

func TestOpenRefusals(t *testing.T) {
	cases := map[string]func(t *testing.T) (instance.Config, error){
		"wrong passphrase": func(t *testing.T) (instance.Config, error) {
			c := setup(t, "file:app", instance.PepperPurpose)
			write(t, c.PassphraseFile, []byte("wrong"))
			return c, keyring.ErrWrongKey
		},
		"readable passphrase file": func(t *testing.T) (instance.Config, error) {
			c := setup(t, "file:app", instance.PepperPurpose)
			if err := os.Chmod(c.PassphraseFile, 0o644); err != nil { // #nosec G302 -- proves the server refuses a readable passphrase file
				t.Fatal(err)
			}
			return c, instance.ErrFileMode
		},
		"no pepper key": func(t *testing.T) (instance.Config, error) {
			return setup(t, "file:app"), instance.ErrNoPepperKey
		},
		"no database key": func(t *testing.T) (instance.Config, error) {
			return setup(t, instance.PepperPurpose), keyring.ErrUnknownPurpose
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			c, want := mk(t)
			inst, log, err := open(c)
			if !errors.Is(err, want) || inst != nil {
				t.Fatalf("err = %v; want %v", err, want)
			}
			if !bytes.Contains(log.Bytes(), []byte(`"severity":"security"`)) {
				t.Fatalf("refusal not audited as security: %s", log)
			}
		})
	}
}

// TestAnchorOnOpen: with an anchor configured, a database that does not
// match it never becomes ready.
func TestAnchorOnOpen(t *testing.T) {
	c := setup(t, "file:app", instance.PepperPurpose)
	inst, _, err := open(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inst.DB().Exec(`CREATE TABLE t (v TEXT)`); err != nil {
		t.Fatal(err)
	}
	a, err := aeadvfs.ComputeAnchor(context.Background(), inst.DB())
	if err != nil {
		t.Fatal(err)
	}
	text, _ := a.MarshalText()
	c.AnchorFile = filepath.Join(filepath.Dir(c.DBPath), "app.anchor")
	write(t, c.AnchorFile, text)
	_ = inst.Close()

	ok, _, err := open(c)
	if err != nil {
		t.Fatalf("matching anchor refused: %v", err)
	}
	if _, err := ok.DB().Exec(`INSERT INTO t VALUES ('changed')`); err != nil {
		t.Fatal(err)
	}
	_ = ok.Close()
	if _, _, err := open(c); !errors.Is(err, aeadvfs.ErrAnchorMismatch) || errors.Is(err, aeadvfs.ErrRestoreInterrupted) {
		t.Fatalf("changed database accepted: %v", err)
	}
	// the marker of an interrupted restore explains the mismatch, and the
	// instance still refuses to open
	write(t, aeadvfs.RestoringFile(c.AnchorFile), []byte("restore\n"))
	if _, _, err := open(c); !errors.Is(err, aeadvfs.ErrAnchorMismatch) || !errors.Is(err, aeadvfs.ErrRestoreInterrupted) {
		t.Fatalf("interrupted restore: %v", err)
	}
}

// TestPolicyFile: a valid policy creates its tables when the instance opens;
// a malformed or invalid one stops the opening.
func TestPolicyFile(t *testing.T) {
	c := setup(t, "file:app", instance.PepperPurpose)
	c.PolicyFile = filepath.Join(filepath.Dir(c.DBPath), "policy.json")
	write(t, c.PolicyFile, []byte(`{"Tables":[{"Name":"users","RowKey":"id","Columns":[{"Name":"nickname"}]}]}`))
	inst, _, err := open(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(inst.Policy().Tables) != 1 || len(inst.GrantsKey()) == 0 {
		t.Fatal("policy or grants key missing")
	}
	if _, err := inst.DB().Exec(`INSERT INTO users (id, nickname) VALUES ('u1', 'ana')`); err != nil {
		t.Fatalf("table not created: %v", err)
	}
	_ = inst.Close()

	for body, want := range map[string]error{
		`{"Tables":[{"Name":"users","Extra":1}]}`: instance.ErrPolicyFile,
		`not json`: instance.ErrPolicyFile,
		`{"Tables":[{"Name":"Bad Name","RowKey":"id"}]}`: policy.ErrInvalidPolicy,
	} {
		write(t, c.PolicyFile, []byte(body))
		if _, _, err := open(c); !errors.Is(err, want) {
			t.Errorf("%s: err = %v; want %v", body, err, want)
		}
	}
}

// TestPassphraseInMemory: the sealed mode gives the passphrase directly.
func TestPassphraseInMemory(t *testing.T) {
	c := setup(t, "file:app", instance.PepperPurpose)
	c.PassphraseFile = ""
	c.Passphrase = []byte(pass)
	inst, _, err := open(c)
	if err != nil {
		t.Fatal(err)
	}
	_ = inst.Close()
	c.Passphrase = []byte("wrong")
	if _, _, err := open(c); !errors.Is(err, keyring.ErrWrongKey) {
		t.Fatalf("wrong passphrase: %v", err)
	}
}

// TestPersistSeal: after enabling the seal, only the typed sealed passphrase
// opens; the old passphrase and any passphrase file are refused.
func TestPersistSeal(t *testing.T) {
	c := setup(t, "file:app", instance.PepperPurpose)
	inst, _, err := open(c)
	if err != nil {
		t.Fatal(err)
	}
	if inst.Sealed() {
		t.Fatal("new keyring reports sealed")
	}
	if err := inst.PersistSeal([]byte("sealed pass"), c.KeyringFile); err != nil {
		t.Fatal(err)
	}
	_ = inst.Close()
	if _, err := os.Stat(c.KeyringFile + ".sealed"); err != nil {
		t.Fatalf("marker file: %v", err)
	}
	if _, _, err := open(c); !errors.Is(err, keyring.ErrWrongKey) {
		t.Fatalf("old passphrase file: %v", err)
	}
	write(t, c.PassphraseFile, []byte("sealed pass"))
	if _, _, err := open(c); !errors.Is(err, instance.ErrSealedKeyring) {
		t.Fatalf("sealed passphrase from a file: %v", err)
	}
	typed := c
	typed.PassphraseFile, typed.Passphrase = "", []byte("sealed pass")
	again, _, err := open(typed)
	if err != nil || !again.Sealed() {
		t.Fatalf("typed sealed passphrase: %v", err)
	}
	_ = again.Close()
}

// Package instance opens the pclited instance: the server keyring, the
// database and the pepper of user keyrings. Nothing else may run before it:
// logins (stage 9c) need the pepper, resources (9d) need the database.
//
// Without the seal (ARCHITECTURE D20) the server keyring passphrase comes from a
// file readable only by the server user; with the seal it will be typed in.
package instance

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/ncruces/go-sqlite3"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// PepperPurpose is the server keyring purpose whose key derives the pepper.
const PepperPurpose = serverkeys.PepperPurpose

// Errors returned by Open.
var (
	ErrNoPepperKey = serverkeys.ErrNoPepperKey
	ErrFileMode    = errors.New("instance: passphrase file readable by group or others")
	ErrPolicyFile  = errors.New("instance: invalid policy file")
	// ErrSealedKeyring means the seal of this keyring is enabled: it opens
	// only with the passphrase typed at the gate, not from a file.
	ErrSealedKeyring = errors.New("instance: the seal is enabled; the passphrase must be typed")
)

// Config locates the instance files.
type Config struct {
	KeyringFile    string // server keyring, sealed with a passphrase
	PassphraseFile string // its passphrase, mode 0600 (unsealed mode)
	Passphrase     []byte // or the passphrase itself (sealed mode); not kept
	DBPath         string // database file
	DBPurpose      string // file layer purpose in the server keyring
	AnchorFile     string // optional: anchor the database must match on open
	// ContinuousAnchorFile, when set, keeps the anchor of every commit
	// (aeadvfs.StartContinuous, ARCHITECTURE D28): the database must match it
	// on open, and each commit updates it before reaching the disk.
	ContinuousAnchorFile string
	PolicyFile           string // optional: JSON policy of the tables served
	// MainName is the name of the database above in /v1/db/{db} (default
	// "main"); Databases are the other databases (ARCHITECTURE D30).
	MainName  string
	Databases []DatabaseConfig
	// Settings are the defaults of the settings changed at run time (D41,
	// D42); each group saved by an administrator replaces its defaults.
	Settings state.Settings
}

// Instance is the open state of the server.
type Instance struct {
	ring      *keyring.Keyring
	store     keyring.Wrapper      // seals the keys of tables created at run time (D37)
	mu        sync.Mutex           // serializes changes of the policies and keys
	rotated   map[string]time.Time // newest stored key per purpose (pcl_keys)
	settings  state.Settings       // settings in force (D41, D42)
	saved     []string             // groups saved by an administrator
	onChange  []func(state.Settings)
	roles     map[string]serverkeys.Role // groups of grants (D45), from pcl_roles
	dir       string                     // folder of the main database: databases created at run time go there (D43)
	log       *audit.Log
	main      *database
	more      map[string]*database
	pepper    []byte
	grantsKey []byte
	ready     atomic.Bool
}

var vfsSeq atomic.Int64

// Open opens the server keyring, derives the pepper, opens the database and,
// if configured, checks it against its anchor. Every step is audited.
func Open(ctx context.Context, c Config, log *audit.Log) (inst *Instance, err error) {
	defer func() { log.Write(audit.Record{Event: "instance.open", Detail: c.DBPath, Error: errText(err)}) }()
	ring, err := openKeyring(c, log)
	if err != nil {
		return nil, err
	}
	inst = &Instance{ring: ring, rotated: map[string]time.Time{}, settings: defaultSettings(c.Settings), dir: filepath.Dir(c.DBPath), log: log}
	defer func() {
		if err != nil {
			_ = inst.Close()
			inst = nil
		}
	}()
	if inst.pepper, err = serverkeys.Pepper(ring); err != nil {
		return inst, err
	}
	if inst.grantsKey, err = serverkeys.GrantsKey(ring); err != nil {
		return inst, err
	}
	if inst.store, err = keyStore(ring); err != nil {
		return inst, err
	}
	if err = checkDatabases(c); err != nil {
		return inst, err
	}
	if inst.main, err = inst.openDatabase(ctx, c.mainDatabase(), false, log); err != nil {
		return inst, err
	}
	if err = inst.loadSavedSettings(ctx); err != nil {
		return inst, err
	}
	if err = inst.openMore(ctx, c.Databases, log); err != nil {
		return inst, err
	}
	inst.ready.Store(true)
	return inst, nil
}

// openMore opens the other databases of the instance: those of the
// databases file (ARCHITECTURE D30), then those created at run time (D43).
func (i *Instance) openMore(ctx context.Context, dbs []DatabaseConfig, log *audit.Log) error {
	i.more = map[string]*database{}
	for _, dc := range dbs {
		d, err := i.openDatabase(ctx, dc, true, log)
		if err != nil {
			return fmt.Errorf("database %s: %w", dc.Name, err)
		}
		i.more[dc.Name] = d
	}
	if err := i.openStored(ctx); err != nil {
		return err
	}
	return i.loadRoles(ctx) // roles name tables of every database (D45)
}

func keyStore(ring *keyring.Keyring) (keyring.Wrapper, error) {
	k, err := serverkeys.KeyStoreKey(ring)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	return keyring.NewKeyWrapper(k)
}

// readPassphrase returns the passphrase given in c, or reads its file,
// refusing a file readable by group or others.
func readPassphrase(c Config) ([]byte, error) {
	if c.PassphraseFile == "" {
		return append([]byte(nil), c.Passphrase...), nil
	}
	info, err := os.Stat(c.PassphraseFile)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, ErrFileMode
	}
	return os.ReadFile(c.PassphraseFile)
}

func openKeyring(c Config, log *audit.Log) (*keyring.Keyring, error) {
	pass, err := readPassphrase(c)
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	sealed, err := os.ReadFile(c.KeyringFile)
	if err != nil {
		return nil, err
	}
	observer := keyring.WithObserver(func(e keyring.Event) {
		log.Write(audit.Record{Event: "keyring." + string(e.Kind), Detail: e.Purpose, Error: errText(e.Err)})
	})
	ring, err := keyring.OpenWithPassphrase(sealed, bytes.TrimRight(pass, "\r\n"), observer)
	if err != nil {
		return nil, err
	}
	// A keyring whose seal is enabled opens only with the typed passphrase.
	if c.PassphraseFile != "" && hasPurpose(ring, serverkeys.SealedPurpose) {
		ring.Wipe()
		return nil, ErrSealedKeyring
	}
	return ring, nil
}

// openDB opens the database twice through one VFS: a read-write pool and a
// query_only pool for the SQL console (no statement on it can write).
func openDB(ring *keyring.Keyring, c DatabaseConfig) (rw, ro *sql.DB, err error) {
	name := fmt.Sprintf("pclited-%d", vfsSeq.Add(1))
	if err := aeadvfs.Register(name, ring, c.Purpose); err != nil {
		return nil, nil, err
	}
	pragmas := `PRAGMA journal_mode=WAL; PRAGMA temp_store=memory; PRAGMA busy_timeout=5000; ` + aeadvfs.NoAutoCheckpoint + `; PRAGMA foreign_keys=ON` // background checkpoints (D41), links enforced (D44)
	if c.ContinuousAnchor != "" {
		pragmas += `; PRAGMA synchronous=FULL` // each commit durable before it is anchored
	}
	rw, err = aeadvfs.Open(c.Path, name, func(conn *sqlite3.Conn) error { return conn.Exec(pragmas) })
	if err != nil {
		return nil, nil, err
	}
	if err := rw.Ping(); err != nil { // creates the file with its layout first
		_ = rw.Close()
		return nil, nil, err
	}
	ro, err = aeadvfs.Open(c.Path, name, func(conn *sqlite3.Conn) error {
		return conn.Exec(`PRAGMA temp_store=memory; PRAGMA busy_timeout=5000; PRAGMA query_only=ON`)
	})
	if err != nil {
		_ = rw.Close()
		return nil, nil, err
	}
	return rw, ro, nil
}

func checkAnchor(ctx context.Context, db *sql.DB, path string) error {
	if path == "" {
		return nil
	}
	text, err := os.ReadFile(path) // #nosec G304 -- anchor file from the operator's configuration
	if err != nil {
		return err
	}
	var want aeadvfs.Anchor
	if err := want.UnmarshalText(bytes.TrimSpace(text)); err != nil {
		return err
	}
	return aeadvfs.MismatchCause(aeadvfs.VerifyAnchor(ctx, db, want), path)
}

// loadPolicy reads and validates the JSON policy (empty path = no tables).
func loadPolicy(path string) (policy.Policy, error) {
	var p policy.Policy
	if path == "" {
		return p, nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- policy file from the operator's configuration
	if err != nil {
		return p, err
	}
	if p, err = policy.ParseJSON(raw); err != nil {
		return p, fmt.Errorf("%w: %w", ErrPolicyFile, err)
	}
	return p, nil
}

// createTables creates the tables of the policy that do not exist yet.
func createTables(ctx context.Context, db *sql.DB, p policy.Policy, ring *keyring.Keyring) error {
	d, err := policy.New(db, p, ring)
	if err != nil {
		return err
	}
	return d.CreateTables(ctx)
}

func hasPurpose(r *keyring.Keyring, purpose string) bool {
	_, err := r.ActiveID(purpose)
	return err == nil
}

// Sealed reports whether the seal of the server keyring is enabled.
func (i *Instance) Sealed() bool { return hasPurpose(i.ring, serverkeys.SealedPurpose) }

// PersistSeal enables the seal for good: it marks the server keyring, seals
// it again under passphrase (the sealed passphrase, typed at the gate) in
// place of keyringFile, and writes the marker file. Afterwards the old
// passphrase and any passphrase file no longer open the instance.
func (i *Instance) PersistSeal(passphrase []byte, keyringFile string) error {
	if !i.Sealed() {
		if _, err := i.ring.Rotate(serverkeys.SealedPurpose); err != nil {
			return err
		}
	}
	sealed, err := i.ring.SealWithPassphrase(passphrase)
	if err != nil {
		return err
	}
	if err := writeAtomic(keyringFile, sealed); err != nil {
		return err
	}
	return writeAtomic(serverkeys.MarkerFile(keyringFile), []byte("sealed\n"))
}

// writeAtomic replaces path with data (mode 0600) through a renamed
// temporary file, so a crash never leaves a half-written keyring.
func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pclited-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(path)) // the rename itself must survive a crash
}

func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- directory of a file from the operator's configuration
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// Ready reports whether the instance is open.
func (i *Instance) Ready() bool { return i != nil && i.ready.Load() }

// DB returns the main database.
func (i *Instance) DB() *sql.DB { return i.main.db }

// ReadDB returns the query_only pool used by the SQL console.
func (i *Instance) ReadDB() *sql.DB { return i.main.readDB }

// Keyring returns the server keyring (to share user keyrings, stage 9c).
func (i *Instance) Keyring() *keyring.Keyring { return i.ring }

// Policy returns the policy of the tables served.
func (i *Instance) Policy() policy.Policy { return i.main.policy }

// Writes is the queue of writers of the main database (D41).
func (i *Instance) Writes() *policy.WriteQueue { return i.main.writes }

// GrantsKey returns a copy of the key that authenticates grants files.
func (i *Instance) GrantsKey() []byte { return append([]byte(nil), i.grantsKey...) }

// Pepper returns a copy of the pepper of user keyrings.
func (i *Instance) Pepper() []byte { return append([]byte(nil), i.pepper...) }

// Close closes the database and wipes the keys held in memory.
func (i *Instance) Close() error {
	i.ready.Store(false)
	var err error
	for _, d := range i.more {
		_ = d.close()
	}
	if i.main != nil {
		err = i.main.close()
	}
	clear(i.pepper)
	clear(i.grantsKey)
	if i.ring != nil {
		i.ring.Wipe()
	}
	return err
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

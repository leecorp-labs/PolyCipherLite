// Package extract writes every value of an instance in clear, for recovery
// and analysis (ARCHITECTURE D46, PROPOSALS P13). It needs three values at
// once: the server keyring passphrase, and the name and passphrase of an
// administrator. Each table goes to <out>/<database>/<table>.jsonl, one row
// per line, with the values that would not open named in "_unreadable".
// The pclited server must be stopped.
package extract

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/instance"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Errors of Run.
var (
	// ErrRefused means the three values did not all match: a wrong keyring
	// passphrase, an unknown user, a wrong passphrase or a user who is not
	// an administrator. Which one is not told.
	ErrRefused = errors.New("extract: keyring passphrase, administrator or passphrase refused")
	// ErrObviousName refuses an administrator called "admin": the name is
	// one of the three values and must not be guessable.
	ErrObviousName = errors.New(`extract: an administrator called "admin" is refused; extract with an administrator whose name is not obvious`)
	// ErrOutput means an output folder that exists and is not empty.
	ErrOutput = errors.New("extract: the output folder exists and is not empty")
)

// Request carries the three values and the output folder.
type Request struct {
	Admin       string
	AdminPass   []byte
	KeyringPass []byte
	Out         string
}

// Table is what was written for one table.
type Table struct {
	Database   string `json:"database"`
	Table      string `json:"table"`
	File       string `json:"file"`
	Rows       int    `json:"rows"`
	Unreadable int    `json:"unreadable_values"`
}

// Report lists the tables written; it is also saved as manifest.json.
type Report struct {
	ExtractedAt string  `json:"extracted_at"`
	By          string  `json:"by"`
	Tables      []Table `json:"tables"`
}

// Run opens the instance with the keyring passphrase, checks the
// administrator and writes every table in clear. Every attempt is audited
// as an insecure event, refusals too.
func Run(ctx context.Context, c instance.Config, usersDir string, req Request, log *audit.Log) (rep Report, err error) {
	defer func() {
		r := audit.Record{Event: "extract", Severity: "insecure", User: req.Admin, Detail: req.Out}
		if err != nil {
			r.Error = err.Error()
		}
		log.Write(r)
	}()
	if req.Admin == "admin" {
		return rep, ErrObviousName
	}
	if err := emptyFolder(req.Out); err != nil {
		return rep, err
	}
	c.Passphrase, c.PassphraseFile = req.KeyringPass, ""
	inst, err := instance.Open(ctx, c, log)
	if err != nil {
		if errors.Is(err, keyring.ErrWrongKey) {
			return rep, ErrRefused
		}
		return rep, err
	}
	defer func() { _ = inst.Close() }()
	if !isAdmin(usersDir, req.Admin, req.AdminPass, inst.Pepper(), inst.GrantsKey()) {
		return rep, ErrRefused
	}
	return write(ctx, inst, req)
}

// isAdmin opens the user's keyring with its passphrase and reads its grants.
func isAdmin(dir, user string, pass, pepper, grantsKey []byte) bool {
	defer clear(pepper)
	defer clear(grantsKey)
	kf, err := serverkeys.UserFile(dir, user)
	if err != nil {
		return false
	}
	sealed, err := os.ReadFile(kf) // #nosec G304 -- name validated by serverkeys.UserFile
	if err != nil {
		return false
	}
	r, err := keyring.OpenWithPassphrase(sealed, pass, keyring.WithPepper(pepper))
	if err != nil {
		return false
	}
	r.Wipe()
	gf, err := serverkeys.GrantsFile(dir, user)
	if err != nil {
		return false
	}
	data, err := os.ReadFile(gf) // #nosec G304 -- name validated by serverkeys.GrantsFile
	if err != nil {
		return false
	}
	g, err := serverkeys.OpenGrants(grantsKey, user, data)
	return err == nil && g.Admin
}

func emptyFolder(dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return ErrOutput
	}
	return nil
}

func write(ctx context.Context, inst *instance.Instance, req Request) (Report, error) {
	rep := Report{ExtractedAt: time.Now().UTC().Format(time.RFC3339), By: req.Admin}
	if err := os.MkdirAll(req.Out, 0o700); err != nil {
		return rep, err
	}
	dbs := inst.Databases()
	dbs[inst.MainName()] = &state.Database{Name: inst.MainName(), DB: inst.DB(), Policy: inst.Policy()}
	names := make([]string, 0, len(dbs))
	for n := range dbs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		tables, err := writeDatabase(ctx, dbs[n], inst.Keyring(), req.Out)
		if err != nil {
			return rep, fmt.Errorf("database %s: %w", n, err)
		}
		rep.Tables = append(rep.Tables, tables...)
	}
	return rep, writeJSON(filepath.Join(req.Out, "manifest.json"), rep)
}

func writeDatabase(ctx context.Context, db *state.Database, ring *keyring.Keyring, out string) ([]Table, error) {
	d, err := policy.New(db.DB, db.Policy, ring)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(out, db.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	var tables []Table
	for _, t := range db.Policy.Tables {
		tb := Table{Database: db.Name, Table: t.Name, File: filepath.Join(db.Name, t.Name+".jsonl")}
		if err := writeTable(ctx, d, t.Name, filepath.Join(out, tb.File), &tb); err != nil {
			return nil, fmt.Errorf("table %s: %w", t.Name, err)
		}
		tables = append(tables, tb)
	}
	return tables, nil
}

func writeTable(ctx context.Context, d *policy.DB, table, path string, tb *Table) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- inside the output folder, names from the policy
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	err = d.Scan(ctx, table, func(row policy.Row, unreadable []string) error {
		tb.Rows++
		if len(unreadable) > 0 {
			tb.Unreadable += len(unreadable)
			row["_unreadable"] = unreadable
		}
		return enc.Encode(row)
	})
	if err == nil {
		err = w.Flush()
	}
	return errors.Join(err, f.Close())
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

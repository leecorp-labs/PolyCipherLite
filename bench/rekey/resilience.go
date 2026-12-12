package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/internal/cli"
	"github.com/leecorp-labs/PolyCipherLite/locales"
	"github.com/leecorp-labs/PolyCipherLite/policy"
)

// The resilience test: five rounds, each breaking (SIGKILL) a process in
// the middle of a re-encryption, of a restore from backup and of a forced
// recovery over a damaged file, at a different point, then checking that
// every value still opens and holds what it must.

const cliPass = "resilience test passphrase 0001"

type round struct {
	name  string
	at    float64 // where to break, as a fraction of the work
	torn  bool    // also leave a half-written block at the end of the WAL
	index int
}

type res struct {
	dir  string
	cfg  settings
	s    *store
	cost map[string]time.Duration // how long each kind of step takes unbroken
}

func resilience(dir string, cfg settings) bool {
	r := &res{dir: dir, cfg: cfg, cost: map[string]time.Duration{}}
	steps := []struct {
		name string
		fn   func() error
	}{{"load", r.load}, {"calibration", r.calibrate}}
	for i, rd := range []round{{name: "break in the middle", at: .5}, {name: "break in the middle again", at: .5},
		{name: "break near the end", at: .9}, {name: "break near the start", at: .1},
		{name: "break in the middle, half-written block on disk", at: .5, torn: true}} {
		rd.index = i + 1
		steps = append(steps, struct {
			name string
			fn   func() error
		}{fmt.Sprintf("round %d: %s (%.0f%%)", rd.index, rd.name, rd.at*100), func() error { return r.round(rd) }})
	}
	for _, p := range steps {
		start := time.Now()
		fmt.Printf("\n== %s\n", p.name)
		if err := p.fn(); err != nil {
			fmt.Printf("FAIL  %s: %v\n", p.name, err)
			return false
		}
		fmt.Printf("ok    %s (%s)\n", p.name, time.Since(start).Round(time.Millisecond))
	}
	return true
}

func (r *res) path(name string) string { return filepath.Join(r.dir, name) }

func (r *res) load() error {
	base := &runner{dir: r.dir, cfg: r.cfg}
	if err := base.load(); err != nil {
		return err
	}
	r.s = base.s
	return r.savePassphraseRing()
}

// savePassphraseRing writes the keyring sealed with a passphrase, for pclite.
func (r *res) savePassphraseRing() error {
	sealed, err := r.s.ring.SealWithPassphrase([]byte(cliPass))
	if err != nil {
		return err
	}
	return os.WriteFile(r.path("pclite.keyring"), sealed, 0o600)
}

// calibrate times each step unbroken, on copies, to know when "half way" is.
func (r *res) calibrate() error {
	if err := r.backup("calib.db"); err != nil {
		return err
	}
	_ = r.s.sql.Close()
	for _, kind := range []string{"restore", "replace"} {
		if err := copyFile(r.path("docs.db"), r.path("calib-target.db")); err != nil {
			return err
		}
		start := time.Now()
		if _, err := r.child(0, nil, r.cliArgs(kind, "calib-target.db", "calib.db")...); err != nil {
			return fmt.Errorf("%s: %w", kind, err)
		}
		r.cost[kind] = time.Since(start)
		report(kind, "%s unbroken", r.cost[kind].Round(time.Millisecond))
	}
	return r.reopen()
}

func (r *res) round(rd round) error {
	backup := fmt.Sprintf("backup-%d.db", rd.index)
	if err := r.backup(backup); err != nil {
		return err
	}
	want, err := r.s.digest()
	if err != nil {
		return err
	}
	if err := errors.Join(r.s.rotate(), r.savePassphraseRing()); err != nil {
		return err
	}
	_ = r.s.sql.Close()
	for _, step := range []func(round, string, string) error{r.brokenReencrypt, r.brokenRestore, r.brokenRecovery} {
		if err := step(rd, backup, want); err != nil {
			return err
		}
	}
	return nil
}

// brokenReencrypt breaks a re-encryption with clients writing, reopens and
// checks every value and every confirmed write.
func (r *res) brokenReencrypt(rd round, _, _ string) error {
	total := 2 * r.cfg.rows
	pr := &progress{acked: map[int64]int64{}, until: int(rd.at * float64(total))}
	done, acked, stop := &pr.done, pr.acked, pr.line
	killed, err := r.child(0, stop, "work", r.dir, "reencrypt")
	if err != nil || !killed {
		return fmt.Errorf("re-encryption not broken (killed %t): %w", killed, err)
	}
	if rd.torn {
		if err := tearWAL(r.path("docs.db-wal")); err != nil {
			return err
		}
	}
	if err := r.reopen(); err != nil {
		return fmt.Errorf("reopening after the break: %w", err)
	}
	left, err := r.s.db.PendingValues(ctx, "docs")
	if err != nil {
		return err
	}
	if err := errors.Join(r.s.verify(r.cfg.rows), r.s.checkAcked(acked)); err != nil {
		return fmt.Errorf("after the break: %w", err)
	}
	report("re-encryption broken", "at %d of %d values; %d left under the old key; %d confirmed writes kept; every value opens", *done, total, left, len(acked))
	if left > total-*done {
		return fmt.Errorf("%d values left, more than the %d not done", left, total-*done)
	}
	_ = r.s.sql.Close()
	return nil
}

// progress reads the output of a re-encrypting child: values done and
// writes confirmed.
type progress struct {
	done, until int
	acked       map[int64]int64
}

// line takes one line and reports when the child must be broken.
func (p *progress) line(line string) bool {
	if v, ok := strings.CutPrefix(line, "p "); ok {
		n, _ := strconv.Atoi(strings.TrimSuffix(v, "."))
		p.done += n
		return p.done >= p.until
	}
	var id, ver int64
	if _, err := fmt.Sscanf(line, "w %d %d.", &id, &ver); err == nil {
		p.acked[id] = max(p.acked[id], ver)
	}
	return false
}

// brokenRestore breaks a restore from backup, checks the database is either
// as before or fully restored, then restores to the end.
func (r *res) brokenRestore(rd round, backup, want string) error {
	if err := r.restoreBroken("restore", rd, backup, want); err != nil {
		return err
	}
	if _, err := r.child(0, nil, r.cliArgs("restore", "docs.db", backup)...); err != nil {
		return fmt.Errorf("restoring after the break: %w", err)
	}
	if err := r.expectRestored(want, "restore finished"); err != nil {
		return err
	}
	if got := r.anchorCheck(); got != "anchor matches" {
		return errors.New("after the restore: " + got)
	}
	return nil
}

// brokenRecovery damages the database, breaks the forced recovery
// (restore --replace) and runs it again at once: the damaged file must be
// kept aside, never overwritten, and the backup restored.
func (r *res) brokenRecovery(rd round, backup, want string) error {
	if err := damage(r.path("docs.db")); err != nil {
		return err
	}
	if err := r.reopen(); err == nil {
		err = r.s.verify(r.cfg.rows)
		_ = r.s.sql.Close()
		if err == nil {
			return errors.New("the damage was not detected")
		}
	}
	damaged, err := sum(r.path("docs.db"))
	if err != nil {
		return err
	}
	if err := r.restoreBroken("replace", rd, backup, want); err != nil {
		return err
	}
	if _, err := r.child(0, nil, r.cliArgs("replace", "docs.db", backup)...); err != nil {
		return fmt.Errorf("forced recovery after the break: %w", err)
	}
	if err := r.expectRestored(want, "forced recovery finished"); err != nil {
		return err
	}
	return r.expectAside(damaged)
}

// restoreBroken runs a restore of kind and kills it at rd.at of its usual
// time, trying earlier while it ends before the kill; the database must then
// be as before or fully restored.
func (r *res) restoreBroken(kind string, rd round, backup, want string) error {
	at := rd.at
	for try := 1; ; try++ {
		killed, err := r.child(time.Duration(at*float64(r.cost[kind])), nil, r.cliArgs(kind, "docs.db", backup)...)
		if err != nil {
			return err
		}
		if killed {
			return r.afterBrokenRestore(kind, want, fmt.Sprintf("broken at %.0f%% of its time", at*100))
		}
		if try == 5 {
			return fmt.Errorf("%s always ended before the break", kind)
		}
		if kind == "replace" { // the database is the backup now: damage it again
			if err := damage(r.path("docs.db")); err != nil {
				return err
			}
		}
		at *= 0.85
	}
}

// afterBrokenRestore checks the database after a broken restore.
func (r *res) afterBrokenRestore(kind, want, state string) error {
	if err := r.reopen(); err != nil {
		if kind == "replace" {
			report(kind+" "+state, "database left unusable (%v): recovery runs again", err)
			return nil
		}
		return fmt.Errorf("%s %s, reopening: %w", kind, state, err)
	}
	defer func() { _ = r.s.sql.Close() }()
	got, err := r.s.digest()
	switch {
	case err != nil && kind == "replace":
		report(kind+" "+state, "database incomplete (%v): recovery runs again", err)
		return nil
	case err != nil:
		return err
	case got == want:
		report(kind+" "+state, "backup fully restored; anchor check: %s", r.anchorCheck())
		return r.s.verify(r.cfg.rows)
	case kind == "replace":
		report(kind+" "+state, "database incomplete: recovery runs again")
		return nil
	}
	report(kind+" "+state, "database as before the restore")
	return r.s.verify(r.cfg.rows)
}

// anchorCheck runs pclite verify against the database anchor.
func (r *res) anchorCheck() string {
	_ = r.s.sql.Close()
	defer func() { _ = r.reopen() }()
	if _, err := r.child(0, nil, "work", r.dir, "cli", "verify", "--keyring", r.path("pclite.keyring"), "--purpose", filePurpose,
		"--db", r.path("docs.db")); err != nil {
		return "pclite verify refuses it and says the restore was interrupted (" + err.Error() + ")"
	}
	return "anchor matches"
}

func (r *res) expectRestored(want, label string) error {
	if err := r.reopen(); err != nil {
		return err
	}
	got, err := r.s.digest()
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("%s: the data differs from the backup", label)
	}
	if err := r.s.verify(r.cfg.rows); err != nil {
		return err
	}
	report(label, "every value of the backup back and opening")
	return nil
}

// expectAside checks that a file set aside is the damaged database, intact.
func (r *res) expectAside(damaged string) error {
	files, _ := filepath.Glob(r.path("docs.db.damaged-*"))
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, "-wal") || strings.HasSuffix(f, "-shm") || strings.HasSuffix(f, "-journal") {
			continue
		}
		n++
		if got, _ := sum(f); got == damaged {
			report("damaged file", "kept aside, intact (%d files aside)", n)
			for _, g := range files {
				_ = os.Remove(g) // #nosec G703 -- test directory
			}
			return nil
		}
	}
	return fmt.Errorf("the damaged database was not kept: %d files aside, none of them it", n)
}

// backup makes a backup with pclite, as an operator would.
func (r *res) backup(name string) error {
	_ = r.s.sql.Close()
	if _, err := r.child(0, nil, "work", r.dir, "cli", "backup", "--keyring", r.path("pclite.keyring"), "--purpose", filePurpose,
		"--db", r.path("docs.db"), "--out", r.path(name)); err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	return r.reopen()
}

func (r *res) cliArgs(kind, db, from string) []string {
	args := []string{"work", r.dir, "cli", "restore", "--keyring", r.path("pclite.keyring"), "--purpose", filePurpose,
		"--db", r.path(db), "--from", r.path(from)}
	if kind == "replace" {
		args = append(args, "--replace")
	}
	return args
}

func (r *res) reopen() error {
	ring, err := loadRing(r.dir)
	if err != nil {
		return err
	}
	s, err := openStore(r.dir, ring, "docs.db")
	if err != nil {
		return err
	}
	if err := s.integrity("quick_check"); err != nil {
		_ = s.sql.Close()
		return err
	}
	r.s = s
	return nil
}

// child runs this program with args. It is killed after the given time
// (0 = never) or when stop reports true for a line of its output; killed
// tells which. Without a kill it must end well.
func (r *res) child(after time.Duration, stop func(string) bool, args ...string) (killed bool, err error) {
	cmd := exec.Command(os.Args[0], args...) // #nosec G204 G702 -- this same program
	var stderr strings.Builder
	cmd.Stderr = io.MultiWriter(os.Stderr, &stderr)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return false, err
	}
	if err := cmd.Start(); err != nil {
		return false, err
	}
	if after > 0 {
		time.AfterFunc(after, func() { _ = cmd.Process.Kill() })
	}
	for sc := bufio.NewScanner(out); sc.Scan(); {
		if line := sc.Text(); stop != nil && strings.HasSuffix(line, ".") && stop(line) {
			_ = cmd.Process.Kill()
			stop = nil
		}
	}
	_ = cmd.Wait()
	if cmd.ProcessState.ExitCode() == -1 {
		return true, nil
	}
	if !cmd.ProcessState.Success() {
		return false, fmt.Errorf("%s ended with code %d: %s", args[2], cmd.ProcessState.ExitCode(), strings.TrimSpace(stderr.String()))
	}
	return false, nil
}

// work is the child side: "reencrypt" with clients writing, or "cli ...".
func work(dir string, args []string, cfg settings) error {
	if len(args) > 0 && args[0] == "cli" {
		msg, err := locales.Load("en")
		if err != nil {
			return err
		}
		env := cli.Env{Out: io.Discard, Err: os.Stderr, Msg: msg,
			ReadPass:  func(string, int) ([]byte, error) { return []byte(cliPass), nil },
			OpenAudit: func(string) (io.WriteCloser, error) { return nopCloser{io.Discard}, nil }}
		if code := cli.Run(ctx, args[1:], env); code != 0 {
			os.Exit(code)
		}
		return nil
	}
	ring, err := loadRing(dir)
	if err != nil {
		return err
	}
	s, err := openStore(dir, ring, "docs.db")
	if err != nil {
		return err
	}
	if len(args) > 0 && args[0] == "rekey" { // the file key study: a rekey to be killed
		return aeadvfs.RekeyPages(ctx, s.sql)
	}
	s.startTraffic(cfg.rows, func(id, ver int64) { _, _ = fmt.Fprintf(os.Stdout, "w %d %d.\n", id, ver) })
	for b := (policy.Batch{}); !b.Done; {
		if b, err = s.db.ReencryptBatch(ctx, "docs", b.Next, cfg.batch); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(os.Stdout, "p %d.\n", b.Values)
	}
	return nil
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

// digest is a summary of every row and its version.
func (s *store) digest() (string, error) {
	rows, err := s.sql.Query(`SELECT id, ver FROM docs ORDER BY id`)
	if err != nil {
		return "", err
	}
	defer func() { _ = rows.Close() }()
	h := sha256.New()
	for rows.Next() {
		var id, ver int64
		if err := rows.Scan(&id, &ver); err != nil {
			return "", err
		}
		_, _ = fmt.Fprintf(h, "%d:%d\n", id, ver)
	}
	return hex.EncodeToString(h.Sum(nil)), rows.Err()
}

// damage flips one bit in 16 pages in the middle of the file.
func damage(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 G703 -- test directory
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return errors.Join(err, f.Close())
	}
	for p := range int64(16) {
		b := make([]byte, 1)
		at := (info.Size()/4096/2+p*7)*4096 + 200
		_, err1 := f.ReadAt(b, at)
		b[0] ^= 1
		_, err2 := f.WriteAt(b, at)
		if err := errors.Join(err1, err2); err != nil {
			return errors.Join(err, f.Close())
		}
	}
	return f.Close()
}

// tearWAL appends half of a WAL frame of random bytes: what a power cut in
// the middle of a write leaves.
func tearWAL(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0) // #nosec G304 G703 -- test directory
	if err != nil {
		return err
	}
	half := make([]byte, (24+4096)/2)
	_, _ = rand.Read(half)
	_, err = f.Write(half)
	return errors.Join(err, f.Close())
}

func sum(path string) (string, error) {
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- test directory
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}

func copyFile(src, dst string) error {
	raw, err := os.ReadFile(src) // #nosec G304 G703 -- test directory
	if err != nil {
		return err
	}
	_ = os.Remove(dst + "-wal")
	_ = os.Remove(dst + "-shm")
	return os.WriteFile(dst, raw, 0o600) // #nosec G703 -- test directory
}

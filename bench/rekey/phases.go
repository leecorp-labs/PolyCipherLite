package main

import (
	"bufio"
	"crypto/rand"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
)

type runner struct {
	dir string
	cfg settings
	s   *store
	old *keyring.Keyring // as it was before the first rotation
}

// report prints one measure.
func report(label, format string, args ...any) {
	fmt.Printf("      %-28s %s\n", label, fmt.Sprintf(format, args...))
}

func (r *runner) load() error {
	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	if err := os.WriteFile(filepath.Join(r.dir, "kek"), kek, 0o600); err != nil {
		return err
	}
	ring := keyring.New()
	for _, p := range append([]string{filePurpose}, columns...) {
		if _, err := ring.Rotate(p); err != nil {
			return err
		}
	}
	if err := saveRing(r.dir, ring); err != nil {
		return err
	}
	r.old, _ = ring.Share(append([]string{filePurpose}, columns...))
	var err error
	if r.s, err = openStore(r.dir, ring, "docs.db"); err != nil {
		return err
	}
	for from := 1; from <= r.cfg.rows; from += 5000 {
		if err := r.s.insert(from, min(from+4999, r.cfg.rows)); err != nil {
			return err
		}
	}
	if err := r.s.verify(r.cfg.rows); err != nil {
		return err
	}
	info, err := os.Stat(filepath.Join(r.dir, "docs.db"))
	if err != nil {
		return err
	}
	report("table", "%d rows, %d sealed values, file %d MB", r.cfg.rows, 2*r.cfg.rows, info.Size()>>20)
	return r.openTime("open, one key")
}

// insert adds rows from..to in one transaction.
func (s *store) insert(from, to int) error {
	nm, err1 := codec.NewColumn(s.ring, "docs", "name")
	bd, err2 := codec.NewColumn(s.ring, "docs", "body")
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	tx, err := s.sql.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	st, err := tx.Prepare(`INSERT INTO docs (id, name, name_idx, body, ver) VALUES (?, ?, ?, ?, 0)`)
	if err != nil {
		return err
	}
	for i := from; i <= to; i++ {
		id := int64(i)
		// the policy row key and value encodings: tag, then content
		rk := []byte{'i', 0, 0, 0, 0, byte(id >> 24), byte(id >> 16), byte(id >> 8), byte(id)} //nolint:gosec // G115: test ids fit in 32 bits
		a, err1 := nm.Encrypt([]byte("s"+name(id)), rk)
		b, err2 := bd.Encrypt([]byte("s"+body(id, 0)), rk)
		idx, err3 := nm.BlindIndex([]byte("s" + name(id)))
		if err := errors.Join(err1, err2, err3); err != nil {
			return err
		}
		if _, err := st.Exec(id, a, idx, b); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// openTime measures opening the database and reading one row.
func (r *runner) openTime(label string) error {
	best := time.Hour
	for range 5 {
		_ = r.s.sql.Close()
		start := time.Now()
		s, err := openStore(r.dir, r.s.ring, "docs.db")
		if err != nil {
			return err
		}
		r.s = s
		if err := s.readOne(1); err != nil {
			return err
		}
		best = min(best, time.Since(start))
	}
	report(label, "%s", best.Round(10*time.Microsecond))
	return nil
}

func (r *runner) newKey() error {
	start := time.Now()
	if err := r.s.rotate(); err != nil {
		return err
	}
	report("create and save the key", "%s", time.Since(start).Round(10*time.Microsecond))
	if err := r.s.expectPending(2 * r.cfg.rows); err != nil {
		return err
	}
	return r.openTime("open, all values old")
}

func (r *runner) batches() error {
	t := r.s.startTraffic(r.cfg.rows, nil)
	start := time.Now()
	time.Sleep(15 * time.Second)
	if err := t.end("without re-encryption", time.Since(start)); err != nil {
		return err
	}
	if err := r.s.rotate(); err != nil { // the traffic moved some values
		return err
	}
	peak := watchMemory()
	t = r.s.startTraffic(r.cfg.rows, nil)
	start = time.Now()
	total, err := r.s.pass(r.cfg.batch, func(policy.Batch) { time.Sleep(10 * time.Millisecond) }) // as pclited
	took := time.Since(start)
	if err := errors.Join(err, t.end("with batches of "+strconv.Itoa(r.cfg.batch), took)); err != nil {
		return err
	}
	report("re-encrypted", "%d values in %s (%.0f/s), %d changed meanwhile, heap peak %d MB", total.Values, took.Round(time.Second),
		float64(total.Values)/took.Seconds(), total.Changed, peak())
	if total.Unreadable != 0 {
		return fmt.Errorf("%d unreadable", total.Unreadable)
	}
	return errors.Join(r.s.expectPending(0), r.s.verify(r.cfg.rows))
}

func (r *runner) wholeTable() error {
	if err := r.s.rotate(); err != nil {
		return err
	}
	peak := watchMemory()
	t := r.s.startTraffic(r.cfg.rows, nil)
	start := time.Now()
	n, err := r.s.db.Reencrypt(ctx)
	took := time.Since(start)
	_ = t.end("with one transaction", took) // its errors are the point of the comparison
	report("re-encrypted", "%d values in %s, heap peak %d MB, error: %v", n, took.Round(time.Second), peak(), err)
	if _, err := r.s.pass(r.cfg.batch, nil); err != nil {
		return err
	}
	return errors.Join(r.s.expectPending(0), r.s.verify(r.cfg.rows))
}

// oldKeys: someone who copied the first keys opens nothing any more.
func (r *runner) oldKeys() error {
	d, err := policy.New(r.s.sql, docs, r.old)
	if err != nil {
		return err
	}
	c, err := d.CheckTable(ctx, "docs")
	if err != nil {
		return err
	}
	report("values opened by a copy", "%d of %d", c.Values-c.Unreadable, c.Values)
	if c.Unreadable != 2*r.cfg.rows {
		return errors.New("the old keys still open values")
	}
	return nil
}

// backup taken while half of the values are under each key opens and holds
// every value.
func (r *runner) backup() error {
	if err := r.s.rotate(); err != nil {
		return err
	}
	b := policy.Batch{}
	for b.Next < int64(r.cfg.rows/2) && !b.Done {
		var err error
		if b, err = r.s.db.ReencryptBatch(ctx, "docs", b.Next, r.cfg.batch); err != nil {
			return err
		}
	}
	if _, err := aeadvfs.Backup(ctx, r.s.sql, filepath.Join(r.dir, "backup.db"), aeadvfs.BackupOptions{VFS: r.s.vfs}); err != nil {
		return err
	}
	if _, err := r.s.pass(r.cfg.batch, nil); err != nil {
		return err
	}
	copied, err := openStore(r.dir, r.s.ring, "backup.db")
	if err != nil {
		return err
	}
	defer func() { _ = copied.sql.Close() }()
	if n, _ := copied.db.PendingValues(ctx, "docs"); n == 0 || n == 2*r.cfg.rows {
		return fmt.Errorf("the backup is not mixed: %d old values", n)
	}
	return errors.Join(copied.verify(r.cfg.rows), r.s.verify(r.cfg.rows))
}

// killed starts processes that rotate, re-encrypt and write, and kills them
// (SIGKILL) at random moments. No write a process confirmed may be lost.
func (r *runner) killed() error {
	_ = r.s.sql.Close()
	acked, wrote, finished := map[int64]int64{}, 0, 0
	for k := range r.cfg.kills {
		n, err := r.killOne(acked, time.Duration(200+mrand.IntN(8000))*time.Millisecond) // #nosec G404 -- a random moment, not a secret
		if err != nil {
			return fmt.Errorf("round %d: %w", k+1, err)
		}
		wrote += n
		ring, err := loadRing(r.dir)
		if err != nil {
			return err
		}
		if r.s, err = openStore(r.dir, ring, "docs.db"); err != nil {
			return fmt.Errorf("round %d, reopening: %w", k+1, err)
		}
		if err := errors.Join(r.s.integrity("quick_check"), r.s.checkAcked(acked)); err != nil {
			return fmt.Errorf("round %d: %w", k+1, err)
		}
		left, err := r.s.db.PendingValues(ctx, "docs")
		if err != nil {
			return err
		}
		if left == 0 {
			finished++
		}
		if k < r.cfg.kills-1 {
			_ = r.s.sql.Close()
		}
	}
	report("kills", "%d (%d with the table partly done), %d confirmed writes, none lost", r.cfg.kills, r.cfg.kills-finished, wrote)
	if _, err := r.s.pass(r.cfg.batch, nil); err != nil {
		return err
	}
	return errors.Join(r.s.expectPending(0), r.s.verify(r.cfg.rows))
}

// killOne runs one child and kills it; acked receives its confirmed writes.
func (r *runner) killOne(acked map[int64]int64, after time.Duration) (int, error) {
	cmd := exec.Command(os.Args[0], "child", r.dir) // #nosec G204 G702 -- this same program
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	time.AfterFunc(after, func() { _ = cmd.Process.Kill() })
	n := 0
	for sc := bufio.NewScanner(out); sc.Scan(); {
		line := sc.Text()
		if !strings.HasSuffix(line, ".") {
			continue // cut by the kill
		}
		var id, ver int64
		if _, err := fmt.Sscanf(line, "%d %d.", &id, &ver); err == nil {
			acked[id] = max(acked[id], ver)
			n++
		}
	}
	_ = cmd.Wait()
	if code := cmd.ProcessState.ExitCode(); code != -1 {
		return n, fmt.Errorf("the process ended by itself (code %d)", code)
	}
	return n, nil
}

func (s *store) checkAcked(acked map[int64]int64) error {
	for id, ver := range acked {
		row, err := s.db.Get(ctx, "docs", id)
		if err != nil {
			return fmt.Errorf("row %d: %w", id, err)
		}
		if got := row["ver"].(int64); got < ver || row["body"] != body(id, got) {
			return fmt.Errorf("row %d: confirmed write %d lost (found %d)", id, ver, got)
		}
	}
	return nil
}

// child rotates and re-encrypts until killed, with clients writing.
func child(dir string, cfg settings) error {
	ring, err := loadRing(dir)
	if err != nil {
		return err
	}
	s, err := openStore(dir, ring, "docs.db")
	if err != nil {
		return err
	}
	s.startTraffic(cfg.rows, func(id, ver int64) { _, _ = fmt.Fprintf(os.Stdout, "%d %d.\n", id, ver) })
	for {
		if err := s.rotate(); err != nil {
			return err
		}
		if _, err := s.pass(cfg.batch, nil); err != nil {
			return err
		}
	}
}

// damaged: values altered before the re-encryption are counted, never
// rewritten; every other value moves on.
func (r *runner) damaged() error {
	ids := []int{1, r.cfg.rows / 2, r.cfg.rows}
	good, err := r.s.alter(ids)
	if err != nil {
		return err
	}
	if err := r.s.rotate(); err != nil {
		return err
	}
	total, err := r.s.pass(r.cfg.batch, nil)
	if err != nil {
		return err
	}
	report("result", "%d re-encrypted, %d damaged found and left as they were", total.Values, total.Unreadable)
	if total.Unreadable != len(ids) || total.Values != 2*r.cfg.rows-len(ids) {
		return fmt.Errorf("batch %+v", total)
	}
	for _, id := range ids { // the original bytes open again: nothing was lost
		if _, err := r.s.sql.Exec(`UPDATE docs SET body = ? WHERE id = ?`, good[id], id); err != nil {
			return err
		}
	}
	if _, err := r.s.pass(r.cfg.batch, nil); err != nil {
		return err
	}
	return errors.Join(r.s.expectPending(0), r.s.verify(r.cfg.rows))
}

// alter changes the last byte of the body of rows ids, and returns the
// original values.
func (s *store) alter(ids []int) (map[int][]byte, error) {
	good := map[int][]byte{}
	for _, id := range ids {
		var b []byte
		if err := s.sql.QueryRow(`SELECT body FROM docs WHERE id = ?`, id).Scan(&b); err != nil {
			return nil, err
		}
		good[id] = append([]byte(nil), b...)
		b[len(b)-1] ^= 1
		if _, err := s.sql.Exec(`UPDATE docs SET body = ? WHERE id = ?`, b, id); err != nil {
			return nil, err
		}
	}
	return good, nil
}

// damagedFile: one bit changed in some pages on disk stops the re-encryption of that copy
// with an error instead of spreading.
func (r *runner) damagedFile() error {
	path := filepath.Join(r.dir, "backup.db")
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- test directory
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	for p := range int64(16) { // neighbours, so pages of the table are among them
		b := make([]byte, 1)
		at := (info.Size()/4096/4+p)*4096 + 100
		_, err1 := f.ReadAt(b, at)
		b[0] ^= 1
		_, err2 := f.WriteAt(b, at)
		if err := errors.Join(err1, err2); err != nil {
			return err
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	s, err := openStore(r.dir, r.s.ring, "backup.db")
	if err != nil {
		return err
	}
	defer func() { _ = s.sql.Close() }()
	_, err = s.pass(r.cfg.batch, nil)
	report("bits changed on disk", "stopped with: %v", err)
	if err == nil {
		return errors.New("not detected")
	}
	return nil
}

// watchMemory samples the heap until the returned function reports the peak.
func watchMemory() func() uint64 {
	runtime.GC()
	stop, done := make(chan struct{}), make(chan uint64)
	go func() {
		var peak uint64
		for {
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapInuse)
			select {
			case <-stop:
				done <- peak >> 20
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()
	return func() uint64 { close(stop); return <-done }
}

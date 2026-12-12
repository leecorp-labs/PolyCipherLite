package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
)

// The file key study (PROPOSALS P23): how long rotating the file key takes
// (aeadvfs.Rekey, a VACUUM) by size of the database, what it costs clients
// meanwhile, how far ordinary writes move pages by themselves, and what a
// kill in the middle leaves. Sizes come from REKEY_FILE_ROWS
// (default "25000,250000,1000000").

func fileKey(dir string, cfg settings) bool {
	sizes := strings.Split(envText("REKEY_FILE_ROWS", "25000,250000,1000000"), ",")
	for i, text := range sizes {
		rows, err := strconv.Atoi(strings.TrimSpace(text))
		if err != nil || rows < 1 {
			fmt.Printf("FAIL  bad size %q\n", text)
			return false
		}
		sub := fmt.Sprintf("%s/size-%d", dir, rows)
		if err := os.MkdirAll(sub, 0o700); err != nil { // #nosec G703 -- test directory
			fmt.Println("FAIL ", err)
			return false
		}
		start := time.Now()
		fmt.Printf("\n== %d rows\n", rows)
		c := cfg
		c.rows = rows
		if err := fileKeyOne(sub, c, i == len(sizes)/2); err != nil {
			fmt.Printf("FAIL  %d rows: %v\n", rows, err)
			return false
		}
		_ = os.RemoveAll(sub) // #nosec G703 -- test directory
		fmt.Printf("ok    %d rows (%s)\n", rows, time.Since(start).Round(time.Millisecond))
	}
	return true
}

func envText(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func fileKeyOne(dir string, cfg settings, kill bool) error {
	r := &res{dir: dir, cfg: cfg, cost: map[string]time.Duration{}}
	base := &runner{dir: dir, cfg: cfg}
	if err := base.load(); err != nil {
		return err
	}
	r.s = base.s
	if err := r.s.rotateFile(); err != nil {
		return err
	}
	// ordinary traffic for a while: how many pages move by themselves
	t := r.s.startTraffic(cfg.rows, nil)
	time.Sleep(10 * time.Second)
	if err := t.end("traffic, no rekey", 10*time.Second); err != nil {
		return err
	}
	if err := r.s.reportPages("after 10 s of traffic"); err != nil {
		return err
	}
	t = r.s.startTraffic(cfg.rows, nil)
	start := time.Now()
	err := aeadvfs.RekeyPages(ctx, r.s.sql)
	took := time.Since(start)
	_ = t.end("during the rekey", took) // writers that waited too long are part of the measure
	if err != nil {
		report("rekey in use (VACUUM)", "refused after %s: %v; writers never left it the database", took.Round(time.Millisecond), err)
		start = time.Now()
		if _, err := aeadvfs.Rekey(ctx, r.s.sql); err != nil {
			return fmt.Errorf("quiet rekey: %w", err)
		}
		took = time.Since(start)
		report("rekey, quiet, with anchor", "%s", took.Round(time.Millisecond))
	} else {
		report("rekey in use (VACUUM)", "%s", took.Round(time.Millisecond))
	}
	if err := errors.Join(r.s.reportPages("after the rekey"), r.s.verify(cfg.rows)); err != nil {
		return err
	}
	if !kill {
		return r.s.sql.Close()
	}
	return r.killedRekey(took)
}

// killedRekey rotates again and kills a process in the middle of the rekey.
func (r *res) killedRekey(took time.Duration) error {
	if err := r.s.rotateFile(); err != nil {
		return err
	}
	_ = r.s.sql.Close()
	killed, err := r.child(took/2, nil, "work", r.dir, "rekey")
	if err != nil || !killed {
		return fmt.Errorf("rekey not broken (killed %t): %w", killed, err)
	}
	if err := r.reopen(); err != nil {
		return fmt.Errorf("reopening after the break: %w", err)
	}
	if err := errors.Join(r.s.reportPages("rekey killed half way"), r.s.verify(r.cfg.rows)); err != nil {
		return err
	}
	start := time.Now()
	if _, err := aeadvfs.Rekey(ctx, r.s.sql); err != nil { // quiet: with its anchor
		return fmt.Errorf("rekey again: %w", err)
	}
	report("rekey, quiet, with anchor", "%s", time.Since(start).Round(time.Millisecond))
	return errors.Join(r.s.reportPages("rekey run again"), r.s.verify(r.cfg.rows), r.s.sql.Close())
}

// rotateFile saves a keyring with a new file key, then uses it.
func (s *store) rotateFile() error {
	next, err := s.ring.Share(append([]string{filePurpose}, columns...))
	if err != nil {
		return err
	}
	if _, err := next.Rotate(filePurpose); err != nil {
		return err
	}
	if err := saveRing(s.dir, next); err != nil {
		return err
	}
	return s.ring.Merge(next, []string{filePurpose})
}

// reportPages prints how many pages each file key seals.
func (s *store) reportPages(label string) error {
	usage, err := aeadvfs.KeyUsage(ctx, s.sql)
	if err != nil {
		return err
	}
	active, err := s.ring.ActiveID(filePurpose)
	if err != nil {
		return err
	}
	total := 0
	for _, n := range usage {
		total += n
	}
	report(label, "%d of %d pages under the newest file key (%.0f%%)", usage[active], total, 100*float64(usage[active])/float64(total))
	return nil
}

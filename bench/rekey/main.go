// Command rekey is the large re-encryption test (ARCHITECTURE D38): it fills
// an encrypted table, rotates its keys and re-encrypts it in every hard
// condition (clients reading and writing, the process killed, a backup in
// the middle, damaged values), checking every single value after each. Run
// it through Compose:
//
//	docker compose run --rm --build rekeytest
//	docker compose run --rm --build resiliencetest   # breaks it on purpose
//
// Settings (environment): REKEY_ROWS (default 1000000), REKEY_BATCH rows
// per transaction (default 500), REKEY_KILLS (default 10), REKEY_DIR where
// the files go (a fresh directory, removed at the end).
package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"
)

type settings struct{ rows, batch, kills int }

var ctx = context.Background()

// studies are the cases run by name; with none, the rekey test runs.
var studies = map[string]func(dir string, cfg settings) bool{
	"resilience": resilience,
	"filekey":    fileKey,
	"writers":    writersStudy,
}

func main() {
	cfg := settings{rows: env("REKEY_ROWS", 1000000), batch: env("REKEY_BATCH", 500), kills: env("REKEY_KILLS", 10)}
	if len(os.Args) == 3 && os.Args[1] == "child" {
		must(child(os.Args[2], cfg))
		return
	}
	if len(os.Args) >= 3 && os.Args[1] == "work" {
		must(work(os.Args[2], os.Args[3:], cfg))
		return
	}
	dir, err := os.MkdirTemp(os.Getenv("REKEY_DIR"), "pcl-rekey-")
	must(err)
	study := run
	if len(os.Args) == 2 {
		if s, found := studies[os.Args[1]]; found {
			study = s
		}
	}
	ok := study(dir, cfg)
	_ = os.RemoveAll(dir) // #nosec G703 -- the directory MkdirTemp just created
	if !ok {
		fmt.Println("rekey test: FAILED")
		os.Exit(1)
	}
	fmt.Println("rekey test: all passed")
}

func run(dir string, cfg settings) bool {
	r := &runner{dir: dir, cfg: cfg}
	for _, p := range []struct {
		name string
		fn   func() error
	}{
		{"load", r.load}, {"new key", r.newKey}, {"batches under traffic", r.batches},
		{"whole table at once, for comparison", r.wholeTable}, {"copied old keys", r.oldKeys},
		{"backup in the middle", r.backup}, {"process killed", r.killed}, {"damaged values", r.damaged}, {"damaged file", r.damagedFile},
	} {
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

func env(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil && n > 0 {
		return n
	}
	return def
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

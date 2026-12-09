// Command load is the load test of PolyCipherLite (ARCHITECTURE D32): the same
// workloads on plain SQLite (ncruces), on the stock ncruces Adiantum VFS, on
// this project's file layer (aeadvfs) and on the file layer plus sealed
// columns (policy). It prints operations per second. Run it through Compose:
//
//	docker compose run --rm --build loadtest
//
// Settings (environment): LOAD_SECONDS per workload (default 5), LOAD_ROWS
// (default 20000), LOAD_READERS concurrent readers (default: CPUs, at most 8),
// LOAD_DIR where the files go (a fresh directory, removed at the end),
// LOAD_ROUNDS rounds with the variants interleaved (default 3; the median
// is printed, since a shared host varies a lot between runs).
package main

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"text/tabwriter"
	"time"
)

type settings struct {
	seconds time.Duration
	rows    int
	readers int
	rounds  int
}

func main() {
	cfg := settings{seconds: time.Duration(env("LOAD_SECONDS", 5)) * time.Second, rows: env("LOAD_ROWS", 20000),
		readers: env("LOAD_READERS", min(runtime.NumCPU(), 8)), rounds: env("LOAD_ROUNDS", 3)}
	dir, err := os.MkdirTemp(os.Getenv("LOAD_DIR"), "pcl-load-")
	if err != nil {
		fail(err)
	}
	defer func() { _ = os.RemoveAll(dir) }() // #nosec G703 -- the directory MkdirTemp just created
	fmt.Printf("load test: %s per workload, %d rows, %d readers, %d rounds (median), %d CPUs, %s\n\n",
		cfg.seconds, cfg.rows, cfg.readers, cfg.rounds, runtime.NumCPU(), runtime.Version())
	vs := variants()
	all := make([][]result, len(vs))
	for round := range cfg.rounds { // variants interleaved, so host drift hits all alike
		for i, v := range vs {
			sub, err := os.MkdirTemp(dir, "round-")
			if err != nil {
				fail(err)
			}
			r, err := run(context.Background(), v, sub, cfg)
			if err != nil {
				fail(fmt.Errorf("%s: %w", v.name, err))
			}
			all[i] = append(all[i], r)
			_, _ = fmt.Fprintf(os.Stderr, "round %d/%d: %s done\n", round+1, cfg.rounds, v.name)
		}
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', tabwriter.AlignRight)
	_, _ = fmt.Fprintln(tw, "variant\tpoint select/s\trange select (50 rows)/s\tinsert (1 per tx)/s\tinsert (100 per tx) rows/s\tmixed reads/s\tmixed writes/s\t")
	for i, v := range vs {
		r := median(all[i])
		_, _ = fmt.Fprintf(tw, "%s\t%.0f\t%.0f\t%.0f\t%.0f\t%.0f\t%.0f\t\n", v.name, r.point, r.rangeSel, r.insert1, r.insert100, r.mixedReads, r.mixedWrites)
	}
	_ = tw.Flush()
}

// median takes the median of each measure across the rounds.
func median(rs []result) result {
	pick := func(get func(result) float64) float64 {
		xs := make([]float64, len(rs))
		for i, r := range rs {
			xs[i] = get(r)
		}
		sort.Float64s(xs)
		return xs[len(xs)/2]
	}
	return result{
		point: pick(func(r result) float64 { return r.point }), rangeSel: pick(func(r result) float64 { return r.rangeSel }),
		insert1: pick(func(r result) float64 { return r.insert1 }), insert100: pick(func(r result) float64 { return r.insert100 }),
		mixedReads: pick(func(r result) float64 { return r.mixedReads }), mixedWrites: pick(func(r result) float64 { return r.mixedWrites }),
	}
}

func env(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

func fail(err error) {
	_, _ = fmt.Fprintln(os.Stderr, "load:", err)
	os.Exit(1)
}

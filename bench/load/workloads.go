package main

import (
	"context"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

type result struct {
	point, rangeSel, insert1, insert100, mixedReads, mixedWrites float64
}

// run opens a variant, loads the rows and measures every workload.
func run(ctx context.Context, v variant, dir string, cfg settings) (result, error) {
	var r result
	s, err := v.open(dir)
	if err != nil {
		return r, err
	}
	rows := int64(cfg.rows)
	next, err := fill(ctx, s, rows)
	if err != nil {
		return r, err
	}
	readers := func(fn func() error) (float64, error) {
		return parallel(cfg.readers, cfg.seconds, fn)
	}
	if r.point, err = readers(func() error { return s.get(ctx, 1+rand.Int64N(rows)) }); err != nil { // #nosec G404 -- load test
		return r, err
	}
	if r.rangeSel, err = readers(func() error { return s.scan(ctx, 1+rand.Int64N(rows-50), 50) }); err != nil { // #nosec G404 -- load test
		return r, err
	}
	if r.insert1, err = parallel(1, cfg.seconds, func() error { next++; return s.insertBatch(ctx, []int64{next}) }); err != nil {
		return r, err
	}
	var batches float64
	batch := func() error {
		ids := make([]int64, 100)
		for i := range ids {
			next++
			ids[i] = next
		}
		return s.insertBatch(ctx, ids)
	}
	if batches, err = parallel(1, cfg.seconds, batch); err != nil {
		return r, err
	}
	r.insert100 = batches * 100
	r.mixedReads, r.mixedWrites, err = mixed(ctx, s, cfg, rows, &next)
	return r, err
}

// fill loads rows 1..rows in batches of 500 and returns the next id.
func fill(ctx context.Context, s store, rows int64) (int64, error) {
	next := int64(1)
	for next <= rows {
		ids := make([]int64, 0, 500)
		for len(ids) < 500 && next <= rows {
			ids = append(ids, next)
			next++
		}
		if err := s.insertBatch(ctx, ids); err != nil {
			return 0, err
		}
	}
	return next, nil
}

// mixed runs the readers and one writer (one row per transaction) at once.
func mixed(ctx context.Context, s store, cfg settings, rows int64, next *int64) (reads, writes float64, err error) {
	var wg sync.WaitGroup
	var werr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		id := *next
		writes, werr = parallel(1, cfg.seconds, func() error { id++; return s.insertBatch(ctx, []int64{id}) })
	}()
	reads, err = parallel(cfg.readers, cfg.seconds, func() error { return s.get(ctx, 1+rand.Int64N(rows)) }) // #nosec G404 -- load test
	wg.Wait()
	*next += int64(writes*cfg.seconds.Seconds()) + 1
	if err == nil {
		err = werr
	}
	return reads, writes, err
}

// parallel runs fn in n goroutines for d and returns operations per second.
func parallel(n int, d time.Duration, fn func() error) (float64, error) {
	var ops atomic.Int64
	var first atomic.Value
	stop := time.Now().Add(d)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(stop) {
				if err := fn(); err != nil {
					first.CompareAndSwap(nil, err)
					return
				}
				ops.Add(1)
			}
		}()
	}
	start := time.Now()
	wg.Wait()
	if err, _ := first.Load().(error); err != nil {
		return 0, err
	}
	return float64(ops.Load()) / time.Since(start).Seconds(), nil
}

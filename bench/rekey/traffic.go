package main

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/policy"
)

// traffic is 4 readers and 2 writers on random rows, checking what they read.
type traffic struct {
	stop          atomic.Bool
	wg            sync.WaitGroup
	mu            sync.Mutex
	reads, writes []time.Duration
	errs          []error
	onWrite       func(id, ver int64) // after each committed write
}

func (s *store) startTraffic(rows int, onWrite func(id, ver int64)) *traffic {
	t := &traffic{onWrite: onWrite}
	for range 4 {
		t.wg.Go(func() { t.loop(&t.reads, func() error { return s.readOne(rand.Int64N(int64(rows)) + 1) }) }) // #nosec G404 -- picks a row, not a secret
	}
	for w := range int64(2) { // each writer has its own rows, so versions only grow
		t.wg.Go(func() {
			t.loop(&t.writes, func() error {
				id := rand.Int64N(int64(rows)/2)*2 + 1 + w // #nosec G404 -- picks a row, not a secret
				ver, err := s.writeOne(id)
				if err == nil && t.onWrite != nil {
					t.onWrite(id, ver)
				}
				return err
			})
		})
	}
	return t
}

func (t *traffic) loop(times *[]time.Duration, op func() error) {
	for !t.stop.Load() {
		start := time.Now()
		err := op()
		took := time.Since(start)
		t.mu.Lock()
		if err != nil {
			t.errs = append(t.errs, err)
		} else {
			*times = append(*times, took)
		}
		t.mu.Unlock()
	}
}

func (s *store) readOne(id int64) error {
	row, err := s.db.Get(ctx, "docs", id)
	if err != nil {
		return err
	}
	if ver, _ := row["ver"].(int64); row["name"] != name(id) || row["body"] != body(id, ver) {
		return fmt.Errorf("row %d read wrong", id)
	}
	return nil
}

func (s *store) writeOne(id int64) (int64, error) {
	row, err := s.db.Get(ctx, "docs", id, "ver")
	if err != nil {
		return 0, err
	}
	ver := row["ver"].(int64) + 1
	return ver, s.db.Update(ctx, "docs", id, policy.Row{"body": body(id, ver), "ver": ver})
}

// end stops the traffic, prints its numbers and returns its errors.
func (t *traffic) end(label string, took time.Duration) error {
	t.stop.Store(true)
	t.wg.Wait()
	fmt.Printf("      %-28s reads %s | writes %s | errors %d\n", label, summary(t.reads, took), summary(t.writes, took), len(t.errs))
	if len(t.errs) > 0 {
		return errors.Join(t.errs[:min(len(t.errs), 3)]...)
	}
	return nil
}

func summary(d []time.Duration, took time.Duration) string {
	if len(d) == 0 {
		return "none"
	}
	slices.Sort(d)
	at := func(p float64) time.Duration { return d[int(p*float64(len(d)-1))].Round(10 * time.Microsecond) }
	return fmt.Sprintf("%.0f/s p50 %s p99 %s max %s", float64(len(d))/took.Seconds(), at(.5), at(.99), at(1))
}

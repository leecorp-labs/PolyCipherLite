package main

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// The API load profile (PROPOSALS P14): clients run the real operations of
// pclited for a while and each operation gets its rate and latencies; with
// "during re-encryption" the same load runs while the table is rotated and
// re-encrypted through the API. LOAD_CLIENTS sets the clients (default 8).

type op struct {
	name string
	run  func(c *client, n int) error
}

var ops = []op{
	{"read a row", func(c *client, n int) error { return c.readRow("admin", n%rowsOf()+1) }},
	{"find by sealed column", func(c *client, n int) error {
		return c.call("admin", "POST", "/v1/tables/"+table+"/find", map[string]any{"column": "name", "value": name(n%rowsOf() + 1)}, nil)
	}},
	{"update a row", func(c *client, n int) error {
		id := n%rowsOf() + 1
		return c.call("admin", "PATCH", fmt.Sprintf("/v1/tables/%s/rows/%d", table, id), map[string]any{"body": body(id, 0)}, nil)
	}},
	{"insert a row", func(c *client, _ int) error {
		id := insertBase + int(insertSeq.Add(1))
		return c.call("admin", "POST", "/v1/tables/"+table+"/rows", map[string]any{"id": strconv.Itoa(id), "name": name(id), "body": body(id, 0), "ver": 0}, nil)
	}},
	{"SQL console", func(c *client, n int) error {
		return c.call("admin", "POST", "/v1/sql", map[string]any{"query": fmt.Sprintf("SELECT id, ver FROM %s WHERE id = '%d'", table, n%rowsOf()+1)}, nil)
	}},
}

var insertSeq atomic.Int64

// insertBase keeps the rows inserted by one run apart from earlier runs.
var insertBase = 1_000_000 + int(time.Now().Unix()%10_000)*100_000

func rowsOf() int {
	if n, err := strconv.Atoi(os.Getenv("LOAD_ROWS")); err == nil && n > 0 {
		return n
	}
	return 10000
}

type sample struct {
	times []time.Duration
	errs  int
	first error // the first error, to tell what failed
}

// load runs every operation from LOAD_CLIENTS clients for seconds, then
// logins from one client, and prints the table; with reencrypt, the table
// is rotated and re-encrypted meanwhile.
func (c *client) load(seconds float64, reencrypt bool) error {
	if err := c.ready(); err != nil {
		return err
	}
	clients := 8
	if n, err := strconv.Atoi(os.Getenv("LOAD_CLIENTS")); err == nil && n > 0 {
		clients = n
	}
	d := time.Duration(seconds * float64(time.Second))
	label := "API load"
	if reencrypt {
		label += " during re-encryption"
		if err := c.call("admin", "POST", "/v1/tables/"+table+"/rotate", nil, nil); err != nil {
			return err
		}
	}
	fmt.Printf("%s: %d clients, %s per operation, %d rows\n", label, clients, d, rowsOf())
	fmt.Printf("%-24s %9s %9s %9s %9s %9s %6s\n", "operation", "req/s", "p50", "p95", "p99", "max", "errors")
	for _, o := range ops {
		stop := make(chan struct{})
		var bg sync.WaitGroup
		if reencrypt {
			bg.Go(func() { c.reencryptUntil(stop) })
		}
		s := c.measure(o, clients, d)
		close(stop)
		bg.Wait()
		printRow(o.name, s, d)
	}
	printRow("login (5, spaced)", c.logins(5), 5*time.Second)
	return nil
}

// logins times a few logins, one second apart: the server limits logins
// per user and address on purpose, so a tight loop measures the limit.
func (c *client) logins(n int) sample {
	var s sample
	for range n {
		start := time.Now()
		if err := c.do("POST", "/v1/login", "", map[string]string{"user": "admin", "passphrase": c.pass}, nil); err != nil {
			s.errs++
		} else {
			s.times = append(s.times, time.Since(start))
		}
		time.Sleep(time.Second)
	}
	return s
}

// reencryptUntil keeps rotating and re-encrypting the table until stop.
func (c *client) reencryptUntil(stop chan struct{}) {
	for {
		select {
		case <-stop:
			return
		default:
		}
		var out struct{ Done bool }
		if err := c.call("admin", "POST", "/v1/tables/"+table+"/reencrypt", nil, &out); err != nil || out.Done {
			_ = c.call("admin", "POST", "/v1/tables/"+table+"/rotate", nil, nil) // keep it busy
		}
	}
}

func (c *client) measure(o op, clients int, d time.Duration) sample {
	var mu sync.Mutex
	var all sample
	var wg sync.WaitGroup
	end := time.Now().Add(d)
	for w := range clients {
		wg.Go(func() {
			var mine sample
			for n := w; time.Now().Before(end); n += clients {
				start := time.Now()
				if err := o.run(c, n); err != nil {
					mine.errs++
					if mine.first == nil {
						mine.first = err
					}
					continue
				}
				mine.times = append(mine.times, time.Since(start))
			}
			mu.Lock()
			all.times = append(all.times, mine.times...)
			all.errs += mine.errs
			if all.first == nil {
				all.first = mine.first
			}
			mu.Unlock()
		})
	}
	wg.Wait()
	return all
}

func printRow(name string, s sample, d time.Duration) {
	if len(s.times) == 0 {
		fmt.Printf("%-24s %9s %9s %9s %9s %9s %6d\n", name, "-", "-", "-", "-", "-", s.errs)
		return
	}
	slices.Sort(s.times)
	at := func(p float64) string {
		return s.times[int(p*float64(len(s.times)-1))].Round(10 * time.Microsecond).String()
	}
	fmt.Printf("%-24s %9.0f %9s %9s %9s %9s %6d\n", name, float64(len(s.times))/d.Seconds(), at(.5), at(.95), at(.99), at(1), s.errs)
	if s.first != nil {
		fmt.Printf("%-24s first error: %v\n", "", s.first)
	}
}

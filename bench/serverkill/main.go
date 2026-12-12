// Command serverkill is the client side of the server resilience test
// (scripts/server-resilience.sh, ARCHITECTURE D38): it talks to a real
// pclited over HTTPS while the script kills the server (SIGKILL) in the
// middle of an automatic re-encryption, and then checks every row.
//
//	pcl-serverkill setup ROWS      create the table, its rows and a reader
//	pcl-serverkill rotate          new keys for the table
//	pcl-serverkill wait FRACTION   return once that share of values moved
//	pcl-serverkill traffic         write and read until the server came back
//	pcl-serverkill check ROWS      check every row (confirmed writes on stdin)
//	pcl-serverkill finish ROWS     wait until nothing is left, then check
//	pcl-serverkill load SECONDS    API load profile (LOAD_CLIENTS, LOAD_ROWS)
//	pcl-serverkill load-reencrypt SECONDS   the same while re-encrypting
//
// Settings: SERVER (default https://pclited:8443), CA (/data/tls/ca.crt),
// DEMO_PASSPHRASE (the passphrase of admin and of the reader it creates).
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const table = "vault"

func name(id int) string { return fmt.Sprintf("name-%d", id) }

func body(id, ver int) string {
	h := sha256.Sum256(fmt.Appendf(nil, "%d/%d", id, ver))
	return fmt.Sprintf("%d/%d %s", id, ver, hex.EncodeToString(h[:]))
}

func main() {
	if len(os.Args) < 2 {
		fail(errors.New("usage: pcl-serverkill setup|rotate|wait|traffic|check|finish [arg]"))
	}
	c, err := newClient()
	if err != nil {
		fail(err)
	}
	arg := 0.0
	if len(os.Args) > 2 {
		arg, _ = strconv.ParseFloat(os.Args[2], 64)
	}
	var run = map[string]func() error{
		"setup":          func() error { return c.setup(int(arg)) },
		"rotate":         func() error { return c.call("admin", "POST", "/v1/tables/"+table+"/rotate", nil, nil) },
		"wait":           func() error { return c.wait(arg) },
		"traffic":        c.traffic,
		"check":          func() error { return c.check(int(arg), readAcked()) },
		"finish":         func() error { return c.finish(int(arg)) },
		"load":           func() error { return c.load(arg, false) },
		"load-reencrypt": func() error { return c.load(arg, true) },
	}[os.Args[1]]
	if run == nil {
		fail(fmt.Errorf("unknown command %q", os.Args[1]))
	}
	if err := run(); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "FAIL ", err)
	os.Exit(1)
}

func (c *client) setup(rows int) error {
	if err := c.ready(); err != nil {
		return err
	}
	cols := []map[string]any{{"name": "name", "encrypted": true, "index": "name_idx"}, {"name": "body", "encrypted": true}, {"name": "ver"}}
	if err := c.call("admin", "POST", "/v1/tables", map[string]any{"name": table, "row_key": "id", "columns": cols}, nil); err != nil {
		return err
	}
	if err := parallel(rows, func(id int) error {
		exists := func() bool { return c.readRow("admin", id) == nil }
		return c.sure("admin", "POST", "/v1/tables/"+table+"/rows", map[string]any{"id": strconv.Itoa(id), "name": name(id), "body": body(id, 0), "ver": 0}, nil, exists)
	}); err != nil {
		return err
	}
	reader := map[string]any{"name": "clerk", "tables": map[string]string{table: "read"}, "decrypt": []string{table},
		"passphrase": map[string]string{"passphrase": c.pass}}
	err := c.sure("admin", "POST", "/v1/users", reader, nil, func() bool { return c.readRow("clerk", 1) == nil })
	if err != nil && !strings.Contains(err.Error(), "user_exists") { // a lost attempt that did create it
		return err
	}
	fmt.Printf("ok    %d rows, 2 sealed values each, and a reader with the keys (%d requests lost on the network and repeated)\n", rows, c.lost.Load())
	return nil
}

// parallel runs fn for ids 1..n with 4 workers and stops at the first
// error. More writers at once let SQLite starve one of them for tens of
// seconds (PROPOSALS P14), which is not what this test is about.
func parallel(n int, fn func(id int) error) error {
	ids := make(chan int)
	var mu sync.Mutex
	var first error
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for id := range ids {
				if err := fn(id); err != nil {
					mu.Lock()
					first = cmpErr(first, fmt.Errorf("row %d: %w", id, err))
					mu.Unlock()
				}
			}
		})
	}
	for id := 1; id <= n; id++ {
		ids <- id
	}
	close(ids)
	wg.Wait()
	return first
}

func cmpErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

// pending returns how many values are still under older keys.
func (c *client) pending() (int, error) {
	var out struct{ Pending int }
	err := c.call("admin", "GET", "/v1/tables/"+table+"/reencrypt", nil, &out)
	return out.Pending, err
}

// wait returns once fraction of the values pending at the first look moved.
func (c *client) wait(fraction float64) error {
	if err := c.ready(); err != nil {
		return err
	}
	start, err := c.pending()
	if err != nil {
		return err
	}
	for deadline := time.Now().Add(10 * time.Minute); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		left, err := c.pending()
		if err != nil {
			return err
		}
		if done := 1 - float64(left)/float64(start); done >= fraction {
			fmt.Printf("ok    %.0f%% of %d values moved (%d left): break now\n", done*100, start, left)
			return nil
		}
	}
	return errors.New("the re-encryption did not progress")
}

// traffic writes (admin) and reads (admin and the reader) until its
// standard input closes, printing each confirmed write as "w ID VER.".
// Failures while the server is down are expected: it logs in again.
func (c *client) traffic() error {
	if err := c.ready(); err != nil {
		return err
	}
	var back atomic.Bool
	var bad atomic.Value
	var wg sync.WaitGroup
	stop := back.Load
	var mu sync.Mutex
	vers := map[int]int{}
	for w := range 2 {
		wg.Go(func() {
			for k := 0; !stop(); k++ {
				id := 1 + w + 2*(k%1000) // each writer its own rows
				mu.Lock()
				ver := vers[id] + 1
				mu.Unlock()
				err := c.call("admin", "PATCH", fmt.Sprintf("/v1/tables/%s/rows/%d", table, id), map[string]any{"body": body(id, ver), "ver": ver}, nil)
				if err != nil {
					c.retry(err)
					continue
				}
				mu.Lock()
				vers[id] = ver
				mu.Unlock()
				fmt.Printf("w %d %d.\n", id, ver)
			}
		})
	}
	for _, user := range []string{"admin", "admin", "clerk", "clerk"} {
		wg.Go(func() {
			for id := 1; !stop(); id = id%4000 + 1 {
				if err := c.readRow(user, id); errors.Is(err, errWrong) {
					bad.Store(err)
				} else if err != nil {
					c.retry(err)
				}
			}
		})
	}
	_, _ = io.Copy(io.Discard, os.Stdin) // the script closes it to stop
	back.Store(true)
	wg.Wait()
	if err, _ := bad.Load().(error); err != nil {
		return err
	}
	return nil
}

var errWrong = errors.New("a row read back wrong")

func (c *client) readRow(user string, id int) error {
	var row struct {
		Name, Body string
		Ver        int
	}
	if err := c.call(user, "GET", fmt.Sprintf("/v1/tables/%s/rows/%d", table, id), nil, &row); err != nil {
		return err
	}
	if row.Name != name(id) || row.Body != body(id, row.Ver) {
		return fmt.Errorf("%w: %d by %s", errWrong, id, user)
	}
	return nil
}

func readAcked() map[int]int {
	acked := map[int]int{}
	for sc := bufio.NewScanner(os.Stdin); sc.Scan(); {
		var id, ver int
		if _, err := fmt.Sscanf(sc.Text(), "w %d %d.", &id, &ver); err == nil {
			acked[id] = max(acked[id], ver)
		}
	}
	return acked
}

// check reads every row as admin and a sample as the reader, whose keys
// come from an envelope written by the server before it was killed.
func (c *client) check(rows int, acked map[int]int) error {
	if err := c.ready(); err != nil {
		return err
	}
	lost := atomic.Int64{}
	err := parallel(rows, func(id int) error {
		var row struct {
			Name, Body string
			Ver        int
		}
		if err := c.sure("admin", "GET", fmt.Sprintf("/v1/tables/%s/rows/%d", table, id), nil, &row, nil); err != nil {
			return err
		}
		if row.Name != name(id) || row.Body != body(id, row.Ver) {
			return errWrong
		}
		if row.Ver < acked[id] {
			lost.Add(1)
		}
		if id%50 == 0 {
			return c.sure("clerk", "GET", fmt.Sprintf("/v1/tables/%s/rows/%d", table, id), nil, &row, nil)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if lost.Load() > 0 {
		return fmt.Errorf("%d confirmed writes lost", lost.Load())
	}
	left, err := c.pending()
	if err != nil {
		return err
	}
	fmt.Printf("ok    every row opens and holds what it must (admin, and the reader on 1 in 50); %d confirmed writes kept; %d values still under old keys; %d requests lost on the network and repeated\n", len(acked), left, c.lost.Load())
	return nil
}

// finish waits until every value is under the newest keys, then checks.
func (c *client) finish(rows int) error {
	if err := c.ready(); err != nil {
		return err
	}
	for deadline := time.Now().Add(10 * time.Minute); ; time.Sleep(time.Second) {
		left, err := c.pending()
		if err != nil {
			return err
		}
		if left == 0 {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%d values left under old keys", left)
		}
	}
	return c.check(rows, nil)
}

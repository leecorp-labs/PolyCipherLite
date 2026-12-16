package main

import (
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
)

// The writers study (PROPOSALS P14, docs/studies/sqlite-wal-writes.md): why
// a few writes wait long while the others go on. SQLite takes one writer at a time; a writer that finds the
// lock taken sleeps and tries again, in no order. The same load runs as
// pclited does it, with writers queued in the process, with checkpoints
// moved to the background, and with both.

const writersStudyRows = 100000

type scenario struct {
	name       string
	queue      bool          // writers wait their turn on a mutex
	background bool          // wal_autocheckpoint=0 and a checkpoint task
	every      time.Duration // how often the task checkpoints (default 1 s)
	limit      int64         // WAL size that makes the task truncate it, holding the queue; 0 = none
	soft       string        // with limit: try "TRUNCATE" or "RESTART" on its own connection, never waiting, without the queue
	plain      bool          // a plain SQLite file (no file encryption), to tell SQLite from aeadvfs
	hard       int64         // with soft: past this size, truncate holding the queue (a ceiling for the disk)
	readPause  time.Duration // pause of each reader between reads (0 = none: the worst case)
	// shipped runs what pclited ships instead of the study's own pieces:
	// policy.WriteQueue and aeadvfs.Checkpointer with its defaults (D41).
	shipped bool
	// longRead adds a reader that holds a read transaction this long after
	// scanning the whole table (a large or slow SELECT); 0 = none.
	longRead time.Duration
	// longReaders is how many such readers run at once (default 1), each
	// starting at its own time, so each holds a different snapshot.
	longReaders int
	// maxReads, when set, lets at most this many long reads run at once
	// (the others wait before they open their transaction).
	maxReads int
	// batches adds a writer of 500-row transactions through the queue,
	// without pause, as a re-encryption does.
	batches bool
}

func writersStudy(dir string, cfg settings) bool {
	cfg.rows = writersStudyRows
	base := &runner{dir: dir, cfg: cfg}
	if err := base.load(); err != nil {
		fmt.Println("FAIL ", err)
		return false
	}
	_ = base.s.sql.Close()
	fmt.Printf("\n8 writers and 4 readers on %d rows, %s each\n", cfg.rows, studyTime)
	fmt.Printf("%-40s %8s %8s %8s %9s %6s %9s %8s %15s %5s\n", "scenario", "writes/s", "p50", "p99", "longest", "errors", "read p99", "WAL max", "lag avg/max", "trunc")
	if err := loadPlain(dir); err != nil { // the same rows in plain SQLite, for comparison
		fmt.Println("FAIL ", err)
		return false
	}
	only := os.Getenv("REKEY_SCENARIO") // one scenario by name, or "prefix*", to repeat them
	for _, sc := range studyScenarios() {
		if only != "" && sc.name != only && !(strings.HasSuffix(only, "*") && strings.HasPrefix(sc.name, strings.TrimSuffix(only, "*"))) {
			continue
		}
		if err := runScenario(dir, sc); err != nil {
			fmt.Println("FAIL ", sc.name, err)
			return false
		}
	}
	return true
}

func runScenario(dir string, sc scenario) error {
	ring, err := loadRing(dir)
	if err != nil {
		return err
	}
	open := openStoreWith
	if sc.plain {
		open = openPlainStore
	}
	s, err := open(dir, ring, "docs.db", sc.pragmas())
	if err != nil {
		return err
	}
	defer func() { _ = s.sql.Close() }()
	r := &study{s: s, sc: sc}
	if sc.maxReads > 0 {
		r.reads3 = make(chan struct{}, sc.maxReads)
	}
	if sc.background {
		r.wg.Go(r.checkpoints)
	}
	var stopShip func()
	if sc.shipped {
		var err error
		if stopShip, err = r.ship(); err != nil {
			return err
		}
	}
	for w := range 8 {
		r.wg.Go(func() { r.writer(int64(w)) })
	}
	for range 4 {
		r.wg.Go(r.reader)
	}
	for i := range max(sc.longReaders, 1) {
		if sc.longRead == 0 {
			break
		}
		r.wg.Go(func() {
			time.Sleep(time.Duration(i) * sc.longRead / time.Duration(max(sc.longReaders, 1))) // staggered snapshots
			r.longReader()
		})
	}
	if sc.batches {
		r.wg.Go(r.batchWriter)
	}
	r.wg.Go(r.watchWAL)
	time.Sleep(studyTime)
	r.stop.Store(true)
	r.wg.Wait()
	if stopShip != nil {
		stopShip() // its counts go into the report
	}
	return r.report()
}

// pragmas are the connection settings of a scenario.
func (sc scenario) pragmas() string {
	extra := ""
	if sc.background || sc.shipped {
		extra = "; PRAGMA wal_autocheckpoint=0"
	}
	if sc.soft == "RESTART" {
		extra += fmt.Sprintf("; PRAGMA journal_size_limit=%d", sc.limit)
	}
	return extra
}

// study is one scenario running.
type study struct {
	s     *store
	sc    scenario
	stop  atomic.Bool
	wg    sync.WaitGroup
	queue sync.Mutex // the queue of writers, when sc.queue

	reads3 chan struct{}         // with sc.maxReads: the long reads allowed at once
	wq     *policy.WriteQueue    // with sc.shipped
	held   timedHold             // how long the checkpointer held the queue
	cp     *aeadvfs.Checkpointer // with sc.shipped

	mu            sync.Mutex
	queued, ran   []time.Duration // of each write: waiting for the queue, then inside SQLite
	batchRuns     []time.Duration // each 500-row batch, inside the queue
	writes, reads []time.Duration
	errs          int
	firstErr      string // kind and text of the first error, to tell what failed
	walMax        int64  // largest WAL file seen
	lagMax        int64  // most WAL frames waiting to be copied into the file
	lagSum, lagN  int64  // to average the frames waiting
	truncates     int    // times the WAL passed its limit and was truncated
}

// studyTime is how long each scenario runs.
const studyTime = 30 * time.Second

func (r *study) walName() string {
	if r.sc.plain {
		return "plain.db-wal"
	}
	return "docs.db-wal"
}

// ship starts what pclited ships: a write queue and the background
// checkpointer with its default settings.
func (r *study) ship() (stop func(), err error) {
	r.wq = &policy.WriteQueue{}
	soft := r.sc.limit // 64 MB as pclited ships, unless the scenario turns it off
	r.held.q = r.wq
	r.cp, err = aeadvfs.StartCheckpointer(r.s.sql, filepath.Join(r.s.dir, strings.TrimSuffix(r.walName(), "-wal")), &r.held,
		aeadvfs.CheckpointSettings{Every: time.Second, SoftLimit: soft, HardLimit: 1 << 30})
	if err != nil {
		return nil, err
	}
	return func() {
		st := r.cp.Stats()
		r.cp.Stop()
		r.mu.Lock()
		r.truncates = int(st.Truncates + st.Forced)
		r.mu.Unlock()
	}, nil
}

// watchWAL samples the size of the WAL file.
func (r *study) watchWAL() {
	for !r.stop.Load() {
		if r.cp != nil {
			r.lag(r.cp.Stats().Lag)
		}
		if info, err := os.Stat(filepath.Join(r.s.dir, r.walName())); err == nil {
			r.mu.Lock()
			r.walMax = max(r.walMax, info.Size())
			r.mu.Unlock()
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// checkpoints copies the WAL into the file every r.sc.every (passive: it
// never waits), and truncates it, holding the queue of writers, once it
// passes r.sc.limit.
func (r *study) checkpoints() {
	every := r.sc.every
	if every == 0 {
		every = time.Second
	}
	conn, err := r.s.sql.Conn(ctx) // the task's own connection
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	if r.sc.soft != "" {
		_, _ = conn.ExecContext(ctx, `PRAGMA busy_timeout=0`) // never waits: tries again next time
	}
	wal := filepath.Join(r.s.dir, r.walName())
	for !r.stop.Load() {
		var busy, log, done int64
		if err := conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`).Scan(&busy, &log, &done); err == nil {
			r.lag(log - done)
		}
		r.bound(conn, wal)
		time.Sleep(every)
	}
}

func (r *study) lag(frames int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lagMax = max(r.lagMax, frames)
	r.lagSum += frames
	r.lagN++
}

// bound truncates the WAL past the soft limit, holding writers past the
// hard one.
func (r *study) bound(conn *sql.Conn, wal string) {
	info, err := os.Stat(wal)
	if err != nil || r.sc.limit <= 0 || info.Size() <= r.sc.limit {
		return
	}
	if r.sc.hard > 0 && info.Size() > r.sc.hard {
		r.hardLimit(conn)
		return
	}
	r.overLimit(conn)
}

// hardLimit truncates the WAL holding the queue: writers wait for it.
func (r *study) hardLimit(conn *sql.Conn) {
	r.queue.Lock()
	_, _ = conn.ExecContext(ctx, `PRAGMA busy_timeout=5000`)
	_, _ = conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	_, _ = conn.ExecContext(ctx, `PRAGMA busy_timeout=0`)
	r.queue.Unlock()
	r.mu.Lock()
	r.truncates++
	r.mu.Unlock()
}

// overLimit brings the WAL back: holding the queue and waiting (hard), or
// trying once without waiting (soft).
func (r *study) overLimit(conn *sql.Conn) {
	if r.sc.soft == "" {
		r.queue.Lock()
		_, _ = conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
		r.queue.Unlock()
	} else {
		var busy, log, done int64
		if err := conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(`+r.sc.soft+`)`).Scan(&busy, &log, &done); err != nil || busy != 0 {
			return
		}
	}
	r.mu.Lock()
	r.truncates++
	r.mu.Unlock()
}

// writer updates rows of its own (w of 8), through the queue if any.
func (r *study) writer(w int64) {
	for !r.stop.Load() {
		id := int64(rand.IntN(writersStudyRows/8))*8 + w + 1 // #nosec G404 -- picks a row
		start := time.Now()
		var in time.Time
		update := func() error {
			in = time.Now()
			return r.s.db.Update(ctx, "docs", id, policy.Row{"body": body(id, 1), "ver": int64(1)})
		}
		var err error
		switch {
		case r.wq != nil:
			err = r.wq.Do(update)
		case r.sc.queue:
			r.queue.Lock()
			err = update()
			r.queue.Unlock()
		default:
			err = update()
		}
		r.split(in.Sub(start), time.Since(in))
		r.record(&r.writes, time.Since(start), err)
	}
}

// split records how long a write waited for the queue and then ran.
func (r *study) split(queued, ran time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queued, r.ran = append(r.queued, queued), append(r.ran, ran)
}

// longReader scans the whole table in a read transaction and holds it.
func (r *study) longReader() {
	for !r.stop.Load() {
		if r.reads3 != nil {
			r.reads3 <- struct{}{}
		}
		tx, err := r.s.sql.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			continue
		}
		var n, size int64
		_ = tx.QueryRowContext(ctx, `SELECT count(*), sum(length(body)) FROM docs`).Scan(&n, &size)
		time.Sleep(r.sc.longRead)
		_ = tx.Rollback()
		if r.reads3 != nil {
			<-r.reads3
		}
	}
}

// batchWriter writes 500-row transactions through the queue, as a
// re-encryption does.
func (r *study) batchWriter() {
	for first := int64(1); !r.stop.Load(); first = first%(writersStudyRows-500) + 500 {
		batch := func() error {
			start := time.Now()
			tx, err := r.s.sql.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE docs SET ver = ver WHERE id BETWEEN ? AND ?`, first, first+499); err != nil {
				_ = tx.Rollback()
				return err
			}
			err = tx.Commit()
			r.mu.Lock()
			r.batchRuns = append(r.batchRuns, time.Since(start))
			r.mu.Unlock()
			return err
		}
		switch {
		case r.wq != nil:
			_ = r.wq.Do(batch)
		case r.sc.queue:
			r.queue.Lock()
			_ = batch()
			r.queue.Unlock()
		default:
			_ = batch()
		}
	}
}

func (r *study) reader() {
	for !r.stop.Load() {
		start := time.Now()
		err := r.s.readOne(rand.Int64N(writersStudyRows) + 1) // #nosec G404 -- picks a row
		r.record(&r.reads, time.Since(start), err)
		if r.sc.readPause > 0 {
			time.Sleep(r.sc.readPause)
		}
	}
}

func (r *study) record(times *[]time.Duration, took time.Duration, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.errs++
		if r.firstErr == "" {
			kind := "read"
			if times == &r.writes {
				kind = "write"
			}
			r.firstErr = fmt.Sprintf("%s after %s: %v", kind, took.Round(time.Millisecond), err)
		}
		return
	}
	*times = append(*times, took)
}

func (r *study) report() error {
	if len(r.writes) == 0 || len(r.reads) == 0 {
		return errors.New("no operation finished")
	}
	slices.Sort(r.writes)
	slices.Sort(r.reads)
	at := func(d []time.Duration, p float64) time.Duration {
		return d[int(p*float64(len(d)-1))].Round(10 * time.Microsecond)
	}
	lag := "inline"
	if r.lagN > 0 {
		lag = fmt.Sprintf("%d/%d", r.lagSum/r.lagN, r.lagMax)
	}
	fmt.Printf("%-40s %8.0f %8s %8s %9s %6d %9s %7dM %15s %5d\n", r.sc.name, float64(len(r.writes))/studyTime.Seconds(), at(r.writes, .5),
		at(r.writes, .99), at(r.writes, 1), r.errs, at(r.reads, .99), r.walMax>>20, lag, r.truncates)
	if r.firstErr != "" {
		fmt.Printf("      first error: %s\n", r.firstErr)
	}
	if len(r.queued) > 0 {
		slices.Sort(r.queued)
		slices.Sort(r.ran)
		fmt.Printf("      writes: waited for the queue p99 %s, longest %s; inside SQLite p99 %s, longest %s\n",
			at(r.queued, .99), at(r.queued, 1), at(r.ran, .99), at(r.ran, 1))
	}
	if len(r.batchRuns) > 0 {
		slices.Sort(r.batchRuns)
		fmt.Printf("      500-row batches: %d, p50 %s, longest %s\n", len(r.batchRuns), at(r.batchRuns, .5), at(r.batchRuns, 1))
	}
	if n, longest, total := r.held.stats(); n > 0 {
		fmt.Printf("      checkpointer held the writers %d times, longest %s, in all %s\n", n, longest.Round(time.Millisecond), total.Round(time.Millisecond))
	}
	return nil
}

// studyScenarios is the before and after of docs/studies/sqlite-wal-writes.md:
// SQLite's own checkpoint inside the writes (before), each change alone,
// both together, and the settings pclited ships (after), with readers that
// never pause and with readers that pause, encrypted and in plain SQLite.
func studyScenarios() []scenario {
	pause := 2 * time.Millisecond
	return []scenario{
		{name: "before: inline checkpoint"},
		{name: "before: inline, plain SQLite", plain: true},
		{name: "queue only", queue: true},
		{name: "background checkpoint only", background: true},
		{name: "queue + background", queue: true, background: true},
		{name: "forced truncate every round", queue: true, background: true, limit: 1, hard: 1},
		{name: "after: as shipped (1 s, 64 MB, 1 GB)", shipped: true, limit: 64 << 20},
		{name: "after: no soft limit", shipped: true},
		{name: "after: as shipped, plain SQLite", shipped: true, plain: true, limit: 64 << 20},
		{name: "readers pause: before", readPause: pause},
		{name: "readers pause: after, as shipped", shipped: true, limit: 64 << 20, readPause: pause},
		{name: "contention: no soft, long reads 500 ms", shipped: true, longRead: 500 * time.Millisecond},
		{name: "contention: no soft, 500-row batches", shipped: true, batches: true},
		{name: "contention: no soft, long reads + batches", shipped: true, longRead: 500 * time.Millisecond, batches: true},
		{name: "contention: as shipped, long reads + batches", shipped: true, limit: 64 << 20, longRead: 500 * time.Millisecond, batches: true},
		{name: "marks: no soft, 2 long readers", shipped: true, longRead: 500 * time.Millisecond, longReaders: 2},
		{name: "marks: no soft, 4 long readers", shipped: true, longRead: 500 * time.Millisecond, longReaders: 4},
		{name: "marks: no soft, 6 long readers", shipped: true, longRead: 500 * time.Millisecond, longReaders: 6},
		{name: "marks: as shipped, 6 long readers", shipped: true, limit: 64 << 20, longRead: 500 * time.Millisecond, longReaders: 6},
		{name: "slow reads: no soft, 6 readers of 3 s", shipped: true, longRead: 3 * time.Second, longReaders: 6},
		{name: "slow reads: as shipped, 6 readers of 3 s", shipped: true, limit: 64 << 20, longRead: 3 * time.Second, longReaders: 6},
		{name: "slow reads: no soft, 6 readers of 3 s + batches", shipped: true, longRead: 3 * time.Second, longReaders: 6, batches: true},
		{name: "slow reads: no soft, 6 readers of 3 s, 3 at once", shipped: true, longRead: 3 * time.Second, longReaders: 6, maxReads: 3},
	}
}

// openPlainStore opens the plain copy (plain.db) the same way, without the
// encrypting VFS: values are still sealed by codec.
func openPlainStore(dir string, ring *keyring.Keyring, _, extra string) (*store, error) {
	pool, err := driver.Open("file:"+filepath.Join(dir, "plain.db"), func(c *sqlite3.Conn) error {
		return c.Exec(`PRAGMA journal_mode=WAL; PRAGMA temp_store=memory; PRAGMA busy_timeout=5000` + extra)
	})
	if err != nil {
		return nil, err
	}
	s := &store{dir: dir, ring: ring, sql: pool}
	if s.db, err = policy.New(pool, docs, ring); err == nil {
		err = s.db.CreateTables(ctx)
	}
	return s, err
}

// loadPlain fills plain.db with the same rows as docs.db.
func loadPlain(dir string) error {
	ring, err := loadRing(dir)
	if err != nil {
		return err
	}
	s, err := openPlainStore(dir, ring, "", "")
	if err != nil {
		return err
	}
	defer func() { _ = s.sql.Close() }()
	for from := 1; from <= writersStudyRows; from += 5000 {
		if err := s.insert(from, min(from+4999, writersStudyRows)); err != nil {
			return err
		}
	}
	return nil
}

// timedHold passes the checkpointer's holds to the queue and times them.
type timedHold struct {
	q              *policy.WriteQueue
	mu             sync.Mutex
	n              int
	longest, total time.Duration
}

func (h *timedHold) Hold(fn func() error) error {
	return h.q.Hold(func() error {
		start := time.Now()
		err := fn()
		d := time.Since(start)
		h.mu.Lock()
		h.n, h.total, h.longest = h.n+1, h.total+d, max(h.longest, d)
		h.mu.Unlock()
		return err
	})
}

func (h *timedHold) stats() (int, time.Duration, time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.n, h.longest, h.total
}

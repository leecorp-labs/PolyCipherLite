package aeadvfs

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/bits"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Continuous anchor (ARCHITECTURE D28): an anchor kept for every commit, with
// no window between a commit and its anchor.
//
// The anchor is the page count and the sum, modulo 2^256, of
// HMAC-SHA-256(k, page number || page content) over every page, with k
// derived from key 1 of the file purpose. It covers the plaintext, so
// checkpoints and rekeying, which seal pages again, do not change it, and a
// commit updates it with the pages it changed only. Without the key nobody
// can compute a term, so no other state matches a stored anchor.
//
// The VFS follows the WAL: frames written by a transaction are collected and,
// when the commit frame is written, the new anchor is computed and handed to
// the store callback, store(prev, next), before that frame reaches the disk.
// Once the WAL sync that makes the commit durable returns, the anchor is
// confirmed with store(next, next). Only between those two calls (a crash
// during the commit) does the previous state stay acceptable; after it, a
// copy of the files from before the commit no longer matches.
// Requirements: WAL mode with synchronous=FULL (or EXTRA), and every writer
// of the file in this process through this VFS (another process's commits
// are not seen and show up as a mismatch at the next start).

const (
	continuousLabel  = "aeadvfs/continuous-anchor"
	continuousPrefix = "pcl-canchor/1"
	continuousPragma = "pcl_canchor_start"
)

// ErrNotWAL means StartContinuous was called on a database not in WAL mode
// with synchronous=FULL or EXTRA.
var ErrNotWAL = errors.New("aeadvfs: the continuous anchor needs journal_mode=WAL and synchronous=FULL")

// ErrContinuousBroken means a commit failed after its anchor was stored; the
// continuous anchor refuses further commits until it is started again.
var ErrContinuousBroken = errors.New("aeadvfs: continuous anchor out of step; start it again")

// ContinuousAnchor is the anchor of one committed state.
type ContinuousAnchor struct {
	Pages uint32
	Sum   [32]byte
}

// MarshalText encodes the anchor as "pcl-canchor/1:<pages>:<hex sum>".
func (a ContinuousAnchor) MarshalText() ([]byte, error) {
	return []byte(continuousPrefix + ":" + strconv.FormatUint(uint64(a.Pages), 10) + ":" + hex.EncodeToString(a.Sum[:])), nil
}

// UnmarshalText decodes the form written by MarshalText.
func (a *ContinuousAnchor) UnmarshalText(text []byte) error {
	parts := strings.Split(string(text), ":")
	if len(parts) != 3 || parts[0] != continuousPrefix {
		return errors.New("aeadvfs: not a continuous anchor")
	}
	pages, err := strconv.ParseUint(parts[1], 10, 32)
	sum, err2 := hex.DecodeString(parts[2])
	if err != nil || err2 != nil || len(sum) != len(a.Sum) {
		return errors.New("aeadvfs: invalid continuous anchor")
	}
	a.Pages = uint32(pages)
	copy(a.Sum[:], sum)
	return nil
}

// Equal compares two anchors in constant time.
func (a ContinuousAnchor) Equal(b ContinuousAnchor) bool {
	return a.Pages == b.Pages && hmac.Equal(a.Sum[:], b.Sum[:])
}

// StoreFunc persists prev and next durably (both are acceptable states)
// before a commit reaches the disk; an error fails the commit. It is called
// again with prev == next once the commit is durable.
type StoreFunc func(prev, next ContinuousAnchor) error

// Continuous is a running continuous anchor.
type Continuous struct{ t *tracker }

// Anchor returns the anchor of the last commit.
func (c *Continuous) Anchor() ContinuousAnchor {
	c.t.mu.Lock()
	defer c.t.mu.Unlock()
	return c.t.anchor()
}

// Stop detaches the anchor: later commits are no longer followed.
func (c *Continuous) Stop() { c.t.owner.setTracker(c.t.db, nil) }

// StartContinuous checkpoints db, computes the anchor of the file, compares
// it with want (when given: the two anchors kept by the store) and from then
// on calls store at every commit. It returns ErrAnchorMismatch when the file
// matches none of want.
func StartContinuous(ctx context.Context, db *sql.DB, store StoreFunc, want ...ContinuousAnchor) (*Continuous, error) {
	if store == nil {
		return nil, errors.New("aeadvfs: nil store")
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if err := checkContinuousMode(ctx, conn); err != nil {
		return nil, err
	}
	if _, err := checkpoint(ctx, conn); err != nil {
		return nil, err
	}
	token := pendingStart(store)
	defer forgetStart(token)
	if _, err := pragmaLocked(ctx, conn, continuousPragma+"='"+token+"'"); err != nil {
		return nil, err
	}
	t := takeStarted(token)
	if t == nil {
		return nil, errors.New("aeadvfs: continuous anchor did not start")
	}
	if !matches(t.anchor(), want) {
		t.owner.setTracker(t.db, nil)
		return nil, ErrAnchorMismatch
	}
	return &Continuous{t}, nil
}

// matches reports whether got equals one of want (any state when want is
// empty: a first start).
func matches(got ContinuousAnchor, want []ContinuousAnchor) bool {
	for _, w := range want {
		if got.Equal(w) {
			return true
		}
	}
	return len(want) == 0
}

// checkContinuousMode requires WAL with synchronous FULL or EXTRA.
func checkContinuousMode(ctx context.Context, conn *sql.Conn) error {
	var mode string
	var sync int
	if err := conn.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil {
		return err
	}
	if err := conn.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&sync); err != nil {
		return err
	}
	if !strings.EqualFold(mode, "wal") || sync < 2 {
		return ErrNotWAL
	}
	return nil
}

// starts hands a store callback to the dbFile that runs the start pragma.
var (
	startsMu sync.Mutex
	starts   = map[string]*tracker{}
)

func pendingStart(store StoreFunc) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	token := hex.EncodeToString(b)
	startsMu.Lock()
	starts[token] = &tracker{store: store}
	startsMu.Unlock()
	return token
}

func takeStarted(token string) *tracker {
	startsMu.Lock()
	defer startsMu.Unlock()
	t := starts[token]
	if t == nil || t.terms == nil {
		return nil
	}
	return t
}

func forgetStart(token string) {
	startsMu.Lock()
	delete(starts, token)
	startsMu.Unlock()
}

// startContinuous runs inside PRAGMA pcl_canchor_start: it computes the term
// of every page and attaches the tracker to this database.
func (f *dbFile) startContinuous(token string) (string, error) {
	startsMu.Lock()
	t := starts[strings.Trim(token, `'"`)]
	startsMu.Unlock()
	if t == nil {
		return "", errors.New("aeadvfs: unknown continuous anchor start")
	}
	first, err := f.keys.Keyring().Lookup(f.keys.Purpose(), 1)
	if err != nil {
		return "", err
	}
	key, err := first.Derive(continuousLabel, sha256.Size)
	if err != nil {
		return "", err
	}
	size, err := f.Size()
	if err != nil {
		return "", err
	}
	t.key, t.terms, t.frames, t.owner, t.db = key, map[uint32][32]byte{}, map[int64]frameTerm{}, f.owner, f.db
	for off := int64(0); off < size; off += PageSize {
		if err := f.readPage(f.plain[:], off); err != nil {
			return "", err
		}
		pgno := uint32(off/PageSize) + 1 // #nosec G115 -- SQLite page numbers fit in 32 bits
		term := t.term(pgno, f.plain[:payloadSize])
		t.terms[pgno] = term
		add(&t.sum, term)
	}
	t.pages = uint32(size / PageSize) // #nosec G115 -- SQLite page numbers fit in 32 bits
	f.owner.setTracker(f.db, t)
	text, _ := t.anchor().MarshalText()
	return string(text), nil
}

// tracker follows the committed state of one database file.
type tracker struct {
	mu     sync.Mutex
	store  StoreFunc
	key    []byte
	terms  map[uint32][32]byte
	sum    [32]byte
	pages  uint32
	frames map[int64]frameTerm // frames written but not committed, by offset
	broken bool
	// unconfirmed: the last commit was stored as (prev, next) and waits for
	// the WAL sync to be confirmed as (next, next).
	unconfirmed bool
	owner       *aeadVFS
	db          string
}

type frameTerm struct {
	pgno uint32
	term [32]byte
}

func (t *tracker) term(pgno uint32, payload []byte) [32]byte {
	m := hmac.New(sha256.New, t.key)
	_ = binary.Write(m, binary.BigEndian, pgno)
	m.Write(payload)
	var out [32]byte
	copy(out[:], m.Sum(nil))
	return out
}

func (t *tracker) anchor() ContinuousAnchor { return ContinuousAnchor{Pages: t.pages, Sum: t.sum} }

// restart forgets frames of a WAL being reset.
func (t *tracker) restart() {
	t.mu.Lock()
	clear(t.frames)
	t.mu.Unlock()
}

// frame records a WAL frame; for a commit frame (commit = page count after
// the commit) it stores the new anchor and returns the function that makes
// it current once the frame is written.
func (t *tracker) frame(off int64, pgno, commit uint32, payload []byte) (func(ok bool), error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.broken {
		return nil, ErrContinuousBroken
	}
	t.frames[off] = frameTerm{pgno: pgno, term: t.term(pgno, payload)}
	if commit == 0 {
		return nil, nil
	}
	next, apply := t.pending(off, commit)
	prev := t.anchor()
	if !next.Equal(prev) {
		if err := t.store(prev, next); err != nil {
			return nil, err
		}
	}
	return func(ok bool) {
		t.mu.Lock()
		defer t.mu.Unlock()
		if !ok {
			t.broken = true
			return
		}
		apply()
		t.unconfirmed = true
	}, nil
}

// synced confirms the last commit once the WAL sync returned. A failed
// confirmation keeps the previous state acceptable and is retried at the
// next sync.
func (t *tracker) synced() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.unconfirmed || t.broken {
		return
	}
	cur := t.anchor()
	if t.store(cur, cur) == nil {
		t.unconfirmed = false
	}
}

// pending computes the anchor after committing the frames up to off, and the
// function that applies them.
func (t *tracker) pending(off int64, commit uint32) (ContinuousAnchor, func()) {
	offs, latest := t.committed(off)
	changes := t.changes(latest, commit)
	sum := t.sum
	for pgno, term := range changes {
		if old, ok := t.terms[pgno]; ok {
			sub(&sum, old)
		}
		if term != nil {
			add(&sum, *term)
		}
	}
	apply := func() {
		for _, o := range offs {
			delete(t.frames, o)
		}
		for pgno, term := range changes {
			if term != nil {
				t.terms[pgno] = *term
			} else {
				delete(t.terms, pgno)
			}
		}
		t.sum, t.pages = sum, commit
	}
	return ContinuousAnchor{Pages: commit, Sum: sum}, apply
}

// changes maps each page the commit touches to its new term, or nil for a
// page beyond the new size (dropped).
func (t *tracker) changes(latest map[uint32][32]byte, commit uint32) map[uint32]*[32]byte {
	out := make(map[uint32]*[32]byte, len(latest))
	for pgno, term := range latest {
		out[pgno] = nil
		if pgno <= commit {
			out[pgno] = &term
		}
	}
	for pgno := range t.terms {
		if pgno > commit {
			out[pgno] = nil
		}
	}
	return out
}

// committed returns the offsets of the frames up to off, in order, and the
// last term written for each page among them.
func (t *tracker) committed(off int64) ([]int64, map[uint32][32]byte) {
	var offs []int64
	for o := range t.frames {
		if o <= off {
			offs = append(offs, o)
		}
	}
	sort.Slice(offs, func(i, j int) bool { return offs[i] < offs[j] })
	latest := map[uint32][32]byte{}
	for _, o := range offs {
		latest[t.frames[o].pgno] = t.frames[o].term
	}
	return offs, latest
}

// add and sub work modulo 2^256 on big-endian 32-byte numbers.
func add(acc *[32]byte, v [32]byte) {
	var carry uint64
	for i := 24; i >= 0; i -= 8 {
		var s uint64
		s, carry = bits.Add64(binary.BigEndian.Uint64(acc[i:]), binary.BigEndian.Uint64(v[i:]), carry)
		binary.BigEndian.PutUint64(acc[i:], s)
	}
}

func sub(acc *[32]byte, v [32]byte) {
	var borrow uint64
	for i := 24; i >= 0; i -= 8 {
		var d uint64
		d, borrow = bits.Sub64(binary.BigEndian.Uint64(acc[i:]), binary.BigEndian.Uint64(v[i:]), borrow)
		binary.BigEndian.PutUint64(acc[i:], d)
	}
}

// trackers of the VFS, by database path.
func (v *aeadVFS) setTracker(db string, t *tracker) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if t == nil {
		delete(v.trackers, db)
		return
	}
	v.trackers[db] = t
}

func (v *aeadVFS) tracker(db string) *tracker {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.trackers[db]
}

// walFrameHeader decodes the page number and the commit size of a WAL frame
// header.
func walFrameHeader(h []byte) (pgno, commit uint32) {
	return binary.BigEndian.Uint32(h[0:4]), binary.BigEndian.Uint32(h[4:8])
}

package aeadvfs

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/ncruces/go-sqlite3"
)

// Integrity anchor (ARCHITECTURE D8, approved 2026-11-29).
//
// Every sealed page carries a 16-byte tag that changes whenever the page is
// written. The anchor is HMAC-SHA-512, keyed from key id 1 of the purpose,
// over the key id and tag of every page in order, then the page count. Stored
// outside the database (e.g. next to the keyring), it detects a database file
// rolled back, in whole or page by page, to any earlier state.
const (
	anchorPragma  = "pcl_anchor"
	anchorLabel   = "aeadvfs/anchor-hmac"
	anchorPrefix  = "pcl-anchor/1"
	anchorRetries = 3
)

var (
	// ErrAnchorMismatch means the database is not in the state recorded by
	// the anchor: it was rolled back or modified outside a protocol that
	// recomputes the anchor after each change.
	ErrAnchorMismatch = errors.New("aeadvfs: database does not match the integrity anchor")
	// ErrAnchorBusy means other connections kept writing while the anchor
	// was computed; retry when the database is idle.
	ErrAnchorBusy = errors.New("aeadvfs: database changed while computing the anchor")
)

// Anchor is the integrity checkpoint of one database file.
type Anchor struct {
	Pages uint64
	MAC   [sha512.Size]byte
}

// MarshalText encodes the anchor as "pcl-anchor/1:<pages>:<hex mac>".
func (a Anchor) MarshalText() ([]byte, error) {
	return []byte(anchorPrefix + ":" + strconv.FormatUint(a.Pages, 10) + ":" + hex.EncodeToString(a.MAC[:])), nil
}

// UnmarshalText decodes the output of MarshalText.
func (a *Anchor) UnmarshalText(text []byte) error {
	parts := strings.Split(string(text), ":")
	if len(parts) != 3 || parts[0] != anchorPrefix {
		return errors.New("aeadvfs: invalid anchor")
	}
	pages, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return errors.New("aeadvfs: invalid anchor page count")
	}
	mac, err := hex.DecodeString(parts[2])
	if err != nil || len(mac) != sha512.Size {
		return errors.New("aeadvfs: invalid anchor mac")
	}
	a.Pages = pages
	copy(a.MAC[:], mac)
	return nil
}

// ComputeAnchor checkpoints the WAL into the database file, blocks writers,
// and computes the anchor of the file. Call it after a batch of changes (for
// example at shutdown) and store the result outside the database.
func ComputeAnchor(ctx context.Context, db *sql.DB) (Anchor, error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return Anchor{}, err
	}
	defer func() { _ = conn.Close() }()

	for range anchorRetries {
		if _, err := checkpoint(ctx, conn); err != nil {
			return Anchor{}, err
		}
		text, err := scan(ctx, conn)
		if err != nil {
			return Anchor{}, err
		}
		// Frames committed between the checkpoint and the scan mean the file
		// was not the latest state, or was being checkpointed: retry.
		copied, err := checkpoint(ctx, conn)
		if err != nil {
			return Anchor{}, err
		}
		if copied <= 0 {
			var a Anchor
			return a, a.UnmarshalText([]byte(text))
		}
	}
	return Anchor{}, ErrAnchorBusy
}

// VerifyAnchor recomputes the anchor and compares it, in constant time, with
// want. It returns ErrAnchorMismatch when they differ.
func VerifyAnchor(ctx context.Context, db *sql.DB, want Anchor) error {
	got, err := ComputeAnchor(ctx, db)
	if err != nil {
		return err
	}
	if got.Pages != want.Pages || !equalMAC(got, want) {
		return ErrAnchorMismatch
	}
	return nil
}

// equalMAC compares two anchor MACs in constant time.
func equalMAC(a, b Anchor) bool { return hmac.Equal(a.MAC[:], b.MAC[:]) }

// checkpoint runs a TRUNCATE checkpoint and returns how many frames it
// copied into the database (-1 outside WAL mode).
func checkpoint(ctx context.Context, conn *sql.Conn) (int, error) {
	var busy, log, copied int
	if err := conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &log, &copied); err != nil {
		return 0, err
	}
	if busy != 0 {
		return 0, ErrAnchorBusy
	}
	return copied, nil
}

// scan computes the anchor inside the VFS while holding the write lock.
func scan(ctx context.Context, conn *sql.Conn) (string, error) {
	return pragmaLocked(ctx, conn, anchorPragma)
}

// pragmaLocked runs one of the VFS pragmas while holding the write lock.
func pragmaLocked(ctx context.Context, conn *sql.Conn, name string) (text string, err error) {
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return "", err
	}
	defer func() {
		if _, cerr := conn.ExecContext(ctx, `COMMIT`); err == nil {
			err = cerr
		}
	}()
	err = conn.QueryRowContext(ctx, `PRAGMA `+name).Scan(&text)
	return text, err
}

// anchor reads every sealed page of the file, checks it and computes the
// anchor text. Called through PRAGMA pcl_anchor.
func (f *dbFile) anchor() (string, error) {
	key, err := f.keys.anchorKey()
	if err != nil {
		return "", err
	}
	size, err := f.Size()
	if err != nil {
		return "", err
	}
	if size%PageSize != 0 {
		return "", sqlite3.IOERR_DATA
	}
	mac := hmac.New(sha512.New, key)
	mac.Write([]byte(anchorPrefix))
	var pages uint64
	for off := int64(0); off < size; off += PageSize {
		if err := f.readPage(f.plain[:], off); err != nil {
			return "", err // also rejects pages that fail authentication
		}
		mac.Write(f.buf[payloadSize : payloadSize+tagSize])
		mac.Write(f.buf[PageSize-keyIDSize:])
		pages++
	}
	_ = binary.Write(mac, binary.LittleEndian, pages)
	return fmt.Sprintf("%s:%d:%x", anchorPrefix, pages, mac.Sum(nil)), nil
}

func (k *pageKeys) anchorKey() ([]byte, error) {
	first, err := k.Keyring().Lookup(k.Purpose(), 1)
	if err != nil {
		return nil, err
	}
	return first.Derive(anchorLabel, sha512.Size)
}

// RestoringFile names the marker that a restore writes next to the anchor
// file of a database before it changes anything, and removes once the new
// anchor is written. Found together with ErrAnchorMismatch, it means a
// restore was interrupted between the copy and the new anchor: run it
// again. It never turns a mismatch into success: anyone able to write the
// directory could plant it.
func RestoringFile(anchorPath string) string { return anchorPath + ".restoring" }

// ErrRestoreInterrupted is returned with ErrAnchorMismatch when the marker
// of RestoringFile is present.
var ErrRestoreInterrupted = errors.New("aeadvfs: a restore of this database was interrupted; run it again")

// MismatchCause adds ErrRestoreInterrupted to an ErrAnchorMismatch when the
// marker of an interrupted restore is next to anchorPath.
func MismatchCause(err error, anchorPath string) error {
	if !errors.Is(err, ErrAnchorMismatch) {
		return err
	}
	if _, serr := os.Stat(RestoringFile(anchorPath)); serr != nil {
		return err
	}
	return errors.Join(ErrRestoreInterrupted, err)
}

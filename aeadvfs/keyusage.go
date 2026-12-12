package aeadvfs

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Key retirement support (ARCHITECTURE D26). KeyUsage tells which key ids the
// pages of a database still use; Rekey rewrites every page with the active
// key. Key id 1 can never be retired from a file purpose: it is the root of
// the anchor key (ComputeAnchor).

const keyUsagePragma = "pcl_key_usage"

// KeyUsage checkpoints the WAL into the file, blocks writers and counts the
// pages sealed with each key id.
func KeyUsage(ctx context.Context, db *sql.DB) (map[uint32]int, error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if _, err := checkpoint(ctx, conn); err != nil {
		return nil, err
	}
	text, err := pragmaLocked(ctx, conn, keyUsagePragma)
	if err != nil {
		return nil, err
	}
	return parseUsage(text)
}

// Rekey rewrites every page with the active key of the file purpose
// (VACUUM, then a checkpoint) and returns the new anchor, since the file
// changed. Run it after a rotation and before retiring old keys, on a quiet
// database (else ErrAnchorBusy; see RekeyPages). It needs free space of
// about twice the database for a while (a temporary copy, then the WAL).
func Rekey(ctx context.Context, db *sql.DB) (Anchor, error) {
	if err := vacuum(ctx, db); err != nil {
		return Anchor{}, err
	}
	return ComputeAnchor(ctx, db)
}

// vacuum rewrites the database with VACUUM, building the new copy in a
// temporary file even on a connection with temp_store=memory: in memory it
// would be limited by SQLite's 256 MiB per connection. The temporary file
// is encrypted with a throwaway key; it goes to SQLITE_TMPDIR (else the
// system temporary directory) and needs about the size of the database.
func vacuum(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	var store int
	if err := conn.QueryRowContext(ctx, `PRAGMA temp_store`).Scan(&store); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA temp_store=FILE`); err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, `VACUUM`)
	_, rerr := conn.ExecContext(ctx, `PRAGMA temp_store=`+strconv.Itoa(store)) // 0, 1 or 2
	return errors.Join(err, rerr)
}

// RekeyPages rewrites every page with the active key of the file purpose
// (VACUUM) while the database stays in use, and computes no anchor: the
// anchor of a database being written does not settle (ErrAnchorBusy). Use
// the continuous anchor (StartContinuous) for such a database, or Rekey
// when it is quiet. Writers wait while it runs; readers do not.
func RekeyPages(ctx context.Context, db *sql.DB) error { return vacuum(ctx, db) }

// keyUsage counts the key ids of the authenticated pages of the file, as
// "id:count,id:count". Called through PRAGMA pcl_key_usage.
func (f *dbFile) keyUsage() (string, error) {
	size, err := f.Size()
	if err != nil {
		return "", err
	}
	counts := map[uint32]int{}
	for off := int64(0); off < size; off += PageSize {
		if err := f.readPage(f.plain[:], off); err != nil {
			return "", err
		}
		counts[binary.LittleEndian.Uint32(f.buf[PageSize-keyIDSize:])]++
	}
	parts := make([]string, 0, len(counts))
	for id, n := range counts {
		parts = append(parts, fmt.Sprintf("%d:%d", id, n))
	}
	return strings.Join(parts, ","), nil
}

func parseUsage(text string) (map[uint32]int, error) {
	out := map[uint32]int{}
	if text == "" {
		return out, nil
	}
	for _, part := range strings.Split(text, ",") {
		idText, nText, ok := strings.Cut(part, ":")
		id, err1 := strconv.ParseUint(idText, 10, 32)
		n, err2 := strconv.Atoi(nText)
		if !ok || err1 != nil || err2 != nil {
			return nil, fmt.Errorf("aeadvfs: invalid key usage %q", text)
		}
		out[uint32(id)] = n
	}
	return out, nil
}

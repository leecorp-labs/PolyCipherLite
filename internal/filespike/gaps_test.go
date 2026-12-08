package filespike_test

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ncruces/go-sqlite3/driver"
)

// TestWrongKeyIsRejected: a database opened with another key, or without the
// encrypting VFS, must not be readable.
func TestWrongKeyIsRejected(t *testing.T) {
	for _, vfsName := range encryptedVFSs {
		t.Run(vfsName, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "t.db")
			db := openDB(t, path, vfsName, newKey(t), "DELETE")
			writeMarkers(t, db)
			_ = db.Close()

			if _, err := countRows(openDB(t, path, vfsName, newKey(t), "DELETE")); err == nil {
				t.Error("read succeeded with a wrong key")
			}
			if _, err := countRows(openDB(t, path, "", "", "DELETE")); err == nil {
				t.Error("read succeeded without the encrypting VFS")
			}
		})
	}
}

// TestBackup: an online backup stays encrypted only when the target is opened
// through the encrypting VFS with a key. A plain target leaks everything.
// VACUUM INTO cannot be used: it does not honor the vfs/hexkey URI parameters
// ("unable to open database file").
func TestBackup(t *testing.T) {
	for _, vfsName := range encryptedVFSs {
		t.Run(vfsName, func(t *testing.T) {
			src := t.TempDir()
			key := newKey(t)
			db := openDB(t, filepath.Join(src, "t.db"), vfsName, key, "DELETE")
			writeMarkers(t, db)

			encDir := t.TempDir()
			encPath := filepath.Join(encDir, "t.db")
			backupTo(t, db, "file:"+encPath+"?vfs="+vfsName+"&hexkey="+key)
			if found := leaks(t, encDir); len(found) > 0 {
				t.Errorf("plaintext in encrypted backup: %v", found)
			}
			if n, err := countRows(openDB(t, encPath, vfsName, key, "DELETE")); err != nil || n != rows {
				t.Errorf("encrypted backup unreadable: rows=%d err=%v", n, err)
			}

			plainDir := t.TempDir()
			backupTo(t, db, "file:"+filepath.Join(plainDir, "t.db"))
			if len(leaks(t, plainDir)) == 0 {
				t.Error("expected a plain VACUUM INTO target to hold plaintext")
			}
		})
	}
}

// TestRollbackIsNotDetected documents a gap: restoring an older copy of the
// file is accepted silently. Stage 3 must add an external counter.
func TestRollbackIsNotDetected(t *testing.T) {
	for _, vfsName := range encryptedVFSs {
		t.Run(vfsName, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "t.db")
			key := newKey(t)
			db := openDB(t, path, vfsName, key, "DELETE")
			writeMarkers(t, db)
			_ = db.Close()
			snapshot := readFile(t, path)

			db = openDB(t, path, vfsName, key, "DELETE")
			mustExec(t, db, `DELETE FROM secrets`)
			_ = db.Close()
			writeFile(t, path, snapshot)

			n, err := countRows(openDB(t, path, vfsName, key, "DELETE"))
			if err != nil || n != rows {
				t.Fatalf("expected the old state to be accepted silently: rows=%d err=%v", n, err)
			}
		})
	}
}

// TestTamperCharacterization flips one byte inside a stored payload. Neither
// VFS authenticates pages: xts garbles one 16-byte block and returns altered
// data without error; adiantum garbles the whole page, which SQLite usually
// reports as corruption. The adiantum outcome is only logged.
func TestTamperCharacterization(t *testing.T) {
	offset := payloadOffset(t)
	for _, vfsName := range encryptedVFSs {
		t.Run(vfsName, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "t.db")
			key := newKey(t)
			db := openDB(t, path, vfsName, key, "DELETE")
			writeMarkers(t, db)
			_ = db.Close()

			raw := readFile(t, path)
			raw[offset] ^= 0x01
			writeFile(t, path, raw)

			db = openDB(t, path, vfsName, key, "DELETE")
			var check string
			err := db.QueryRow(`PRAGMA integrity_check`).Scan(&check)
			t.Logf("integrity_check: %q err=%v", check, err)
			n, err := countRows(db)
			t.Logf("count: %d err=%v", n, err)
			silent, err := silentlyCorrupted(db)
			t.Logf("payloads returned altered without error: %d err=%v", silent, err)
			if vfsName == "xts" && silent == 0 {
				t.Error("expected xts to return altered data without error")
			}
		})
	}
}

// payloadOffset writes the same data to an unencrypted database and returns
// the file offset of one payload. Both VFSs preserve length and position, so
// the offset is valid for the encrypted files too.
func payloadOffset(t *testing.T) int {
	t.Helper()
	path := filepath.Join(t.TempDir(), "plain.db")
	db := openDB(t, path, "", "", "DELETE")
	writeMarkers(t, db)
	_ = db.Close()
	i := bytes.Index(readFile(t, path), []byte(payloadPrefix+"0100-"))
	if i < 0 {
		t.Fatal("payload not found in the plain database")
	}
	return i + len(payloadPrefix) + 8 // inside the padding of that payload
}

// silentlyCorrupted counts payloads that read back without error but differ
// from what writeMarkers stored.
func silentlyCorrupted(db *sql.DB) (int, error) {
	rs, err := db.Query(`SELECT id, payload FROM secrets ORDER BY id`)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rs.Close() }()
	n := 0
	for rs.Next() {
		var id int
		var payload string
		if err := rs.Scan(&id, &payload); err != nil {
			return n, err
		}
		want := fmt.Sprintf("%s%04d-%s", payloadPrefix, id-1, strings.Repeat("x", 200))
		if payload != want {
			n++
		}
	}
	return n, rs.Err()
}

// backupTo copies the main database of db to dstURI with the SQLite online
// backup API. The key goes in the URI only because this is a test.
func backupTo(t *testing.T, db *sql.DB, dstURI string) {
	t.Helper()
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	err = conn.Raw(func(dc any) error {
		return dc.(driver.Conn).Raw().Backup("main", dstURI)
	})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func writeFile(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

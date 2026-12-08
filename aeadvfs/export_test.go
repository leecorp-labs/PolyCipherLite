package aeadvfs_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
)

// TestExportToAnotherKey moves a database to another keyring purpose (a
// re-key): the copy opens only with the new registration.
func TestExportToAnotherKey(t *testing.T) {
	oldVFS, _ := newVFS(t)
	newName, _ := newVFS(t)
	db := open(t, filepath.Join(t.TempDir(), "t.db"), oldVFS, "WAL")
	fill(t, db, 0, rows)
	dir := t.TempDir()
	dst := filepath.Join(dir, "rekeyed.db")
	var log auditLog
	a, err := aeadvfs.Export(context.Background(), db, dst, aeadvfs.ExportOptions{To: newName, Audit: log.record})
	if err != nil {
		t.Fatal(err)
	}
	if found := leaks(t, dir); len(found) > 0 {
		t.Fatalf("plaintext in the export: %v", found)
	}
	copyDB := open(t, dst, newName, "WAL") // same mode: switching it rewrites page 1 (a write)
	if err := check(copyDB, rows); err != nil {
		t.Fatal(err)
	}
	if err := verify(copyDB, a); err != nil {
		t.Fatalf("export anchor: %v", err)
	}
	if _, err := openErr(dst, oldVFS); err == nil {
		t.Fatal("the old key still opens the re-keyed copy")
	}
	if len(log) != 1 || log[0].Kind != aeadvfs.EventExport || log[0].Insecure || log[0].Err != nil {
		t.Fatalf("audit = %+v", log)
	}
}

func TestExportRefusesExistingTarget(t *testing.T) {
	name, _ := newVFS(t)
	db := open(t, filepath.Join(t.TempDir(), "t.db"), name, "WAL")
	dst := filepath.Join(t.TempDir(), "exists.db")
	if err := os.WriteFile(dst, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := aeadvfs.Export(context.Background(), db, dst, aeadvfs.ExportOptions{To: name}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("export over an existing file: %v", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "keep me" {
		t.Fatal("existing file overwritten")
	}
}

// TestPlaintextExportNeedsOptIn: without AllowPlaintext nothing is written
// and the refusal is audited as insecure.
func TestPlaintextExportNeedsOptIn(t *testing.T) {
	name, _ := newVFS(t)
	db := open(t, filepath.Join(t.TempDir(), "t.db"), name, "WAL")
	dst := filepath.Join(t.TempDir(), "plain.db")
	var log auditLog
	if _, err := aeadvfs.Export(context.Background(), db, dst, aeadvfs.ExportOptions{Audit: log.record}); !errors.Is(err, aeadvfs.ErrPlaintextRefused) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("refused export wrote a file")
	}
	if len(log) != 1 || !log[0].Insecure || log[0].Err == nil {
		t.Fatalf("audit = %+v", log)
	}
}

// TestPlaintextExportWithOptIn: the copy is a plain SQLite file and the event
// is insecure.
func TestPlaintextExportWithOptIn(t *testing.T) {
	name, _ := newVFS(t)
	db := open(t, filepath.Join(t.TempDir(), "t.db"), name, "WAL")
	fill(t, db, 0, 10)
	dst := filepath.Join(t.TempDir(), "plain.db")
	var log auditLog
	if _, err := aeadvfs.Export(context.Background(), db, dst, aeadvfs.ExportOptions{AllowPlaintext: true, Audit: log.record}); err != nil {
		t.Fatal(err)
	}
	plain, err := sqlOpenPlain(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = plain.Close() }()
	if err := check(plain, 10); err != nil {
		t.Fatalf("plain copy unreadable: %v", err)
	}
	if len(log) != 1 || !log[0].Insecure || log[0].Err != nil {
		t.Fatalf("audit = %+v", log)
	}
}

// TestImportPlainDatabase brings an ordinary SQLite file into the VFS; the
// source file is left untouched.
func TestImportPlainDatabase(t *testing.T) {
	src := filepath.Join(t.TempDir(), "legacy.db")
	plain, err := sqlOpenPlain(src)
	if err != nil {
		t.Fatal(err)
	}
	fill(t, plain, 0, rows)
	_ = plain.Close()
	before, _ := os.ReadFile(src)

	name, _ := newVFS(t)
	dir := t.TempDir()
	db := open(t, filepath.Join(dir, "t.db"), name, "WAL")
	var log auditLog
	a, err := aeadvfs.Import(context.Background(), db, src, "", log.record)
	if err != nil {
		t.Fatal(err)
	}
	if err := check(db, rows); err != nil {
		t.Fatal(err)
	}
	if err := verify(db, a); err != nil {
		t.Fatal(err)
	}
	if found := leaks(t, dir); len(found) > 0 {
		t.Fatalf("plaintext after import: %v", found)
	}
	assertSourceUntouched(t, src, before)
	if len(log) != 1 || log[0].Kind != aeadvfs.EventImport || !log[0].Insecure {
		t.Fatalf("audit = %+v", log)
	}
}

// assertSourceUntouched checks that src still holds before and that no
// temporary file was left in its directory.
func assertSourceUntouched(t *testing.T, src string, before []byte) {
	t.Helper()
	if after, _ := os.ReadFile(src); string(after) != string(before) {
		t.Fatal("import modified the source file")
	}
	if entries, _ := os.ReadDir(filepath.Dir(src)); len(entries) != 1 {
		t.Fatalf("temporary files left next to the source: %d entries", len(entries))
	}
}

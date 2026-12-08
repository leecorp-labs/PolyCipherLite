package queries_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/queries"
	"github.com/ncruces/go-sqlite3/driver"
)

var (
	ctx = context.Background()
	now = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	q   = queries.Query{Name: "by_email", SQL: "SELECT id FROM users WHERE email_idx = :email", Description: "d",
		Params: []queries.Param{{Name: "email", Index: "users.email"}}}
)

// store opens a database with the queries table and q in it.
func store(t *testing.T) *sql.DB {
	t.Helper()
	db, err := driver.Open("file:" + filepath.Join(t.TempDir(), "q.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := queries.Ensure(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := queries.Create(ctx, db, q, "ana", now); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestStoreCreate(t *testing.T) {
	db := store(t)
	if err := queries.Create(ctx, db, q, "ana", now); !errors.Is(err, queries.ErrExists) {
		t.Errorf("duplicate: %v", err)
	}
	if err := queries.Create(ctx, db, queries.Query{Name: "Bad Name"}, "ana", now); !errors.Is(err, queries.ErrName) {
		t.Errorf("bad name: %v", err)
	}
}

func TestStoreUpdateDelete(t *testing.T) {
	db := store(t)
	q := q
	q.Description = "changed"
	if err := queries.Update(ctx, db, q, "bia", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := queries.Get(ctx, db, "by_email")
	if err != nil || got.Description != "changed" || got.CreatedBy != "ana" || got.UpdatedBy != "bia" || got.Params[0].Index != "users.email" {
		t.Fatalf("get: %+v %v", got, err)
	}
	if list, err := queries.List(ctx, db); err != nil || len(list) != 1 {
		t.Fatalf("list: %v %v", list, err)
	}
}

func TestStoreDelete(t *testing.T) {
	db := store(t)
	if err := queries.Delete(ctx, db, "by_email"); err != nil {
		t.Fatal(err)
	}
	if _, err := queries.Get(ctx, db, "by_email"); !errors.Is(err, queries.ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
	if err := queries.Delete(ctx, db, "by_email"); !errors.Is(err, queries.ErrNotFound) {
		t.Errorf("delete twice: %v", err)
	}
}

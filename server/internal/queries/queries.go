// Package queries stores the named queries of a database (ARCHITECTURE D33):
// SQL written by an administrator, which clients run by name, sending only
// values. They live in the table pcl_queries of the database itself, so
// they are sealed, anchored and backed up with it, and each database has
// its own. The API validates the SQL before storing it.
package queries

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"time"
)

// Table is the reserved table that holds the queries.
const Table = "pcl_queries"

// Errors of the store.
var (
	ErrNotFound = errors.New("queries: no query with that name")
	ErrExists   = errors.New("queries: a query with that name exists")
	ErrName     = errors.New("queries: invalid query name")
)

var nameSyntax = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// ValidName reports whether name can name a query.
func ValidName(name string) bool { return nameSyntax.MatchString(name) }

// Param is a parameter of a query, written ":name" in the SQL. With Index
// ("<table>.<column>", an encrypted column with a blind index), the value
// sent by the client is replaced by its blind index, computed with the
// caller's key, so the query can compare it with the index column.
type Param struct {
	Name  string `json:"name"`
	Index string `json:"index,omitempty"`
}

// Query is one named query.
type Query struct {
	Name        string  `json:"name"`
	SQL         string  `json:"sql,omitempty"`
	Description string  `json:"description"`
	Params      []Param `json:"params"`
	CreatedBy   string  `json:"created_by,omitempty"`
	CreatedAt   string  `json:"created_at,omitempty"`
	UpdatedBy   string  `json:"updated_by,omitempty"`
	UpdatedAt   string  `json:"updated_at,omitempty"`
}

// Ensure creates the table if it does not exist.
func Ensure(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+Table+` (
		name TEXT PRIMARY KEY, sql TEXT NOT NULL, params TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
		created_by TEXT NOT NULL, created_at TEXT NOT NULL, updated_by TEXT NOT NULL, updated_at TEXT NOT NULL)`)
	return err
}

const columns = `name, sql, params, description, created_by, created_at, updated_by, updated_at`

// List returns every query, by name.
func List(ctx context.Context, db *sql.DB) ([]Query, error) {
	rows, err := db.QueryContext(ctx, `SELECT `+columns+` FROM `+Table+` ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]Query, 0, 16)
	for rows.Next() {
		q, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// Get returns the query called name, or ErrNotFound.
func Get(ctx context.Context, db *sql.DB, name string) (Query, error) {
	q, err := scan(db.QueryRowContext(ctx, `SELECT `+columns+` FROM `+Table+` WHERE name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return Query{}, ErrNotFound
	}
	return q, err
}

type scanner interface{ Scan(...any) error }

func scan(s scanner) (Query, error) {
	var q Query
	var params string
	err := s.Scan(&q.Name, &q.SQL, &params, &q.Description, &q.CreatedBy, &q.CreatedAt, &q.UpdatedBy, &q.UpdatedAt)
	if err == nil {
		err = json.Unmarshal([]byte(params), &q.Params)
	}
	return q, err
}

// Create stores a new query made by user; ErrExists when the name is taken.
func Create(ctx context.Context, db *sql.DB, q Query, user string, now time.Time) error {
	if !ValidName(q.Name) {
		return ErrName
	}
	params, err := json.Marshal(q.Params)
	if err != nil {
		return err
	}
	ts := now.UTC().Format(time.RFC3339)
	res, err := db.ExecContext(ctx, `INSERT INTO `+Table+` (`+columns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (name) DO NOTHING`,
		q.Name, q.SQL, string(params), q.Description, user, ts, user, ts)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrExists
	}
	return nil
}

// Update replaces the SQL, parameters and description of a query.
func Update(ctx context.Context, db *sql.DB, q Query, user string, now time.Time) error {
	params, err := json.Marshal(q.Params)
	if err != nil {
		return err
	}
	res, err := db.ExecContext(ctx, `UPDATE `+Table+` SET sql = ?, params = ?, description = ?, updated_by = ?, updated_at = ? WHERE name = ?`,
		q.SQL, string(params), q.Description, user, now.UTC().Format(time.RFC3339), q.Name)
	return affected(res, err)
}

// Delete removes a query.
func Delete(ctx context.Context, db *sql.DB, name string) error {
	return affected(db.ExecContext(ctx, `DELETE FROM `+Table+` WHERE name = ?`, name))
}

func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

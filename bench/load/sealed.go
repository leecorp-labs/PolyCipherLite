package main

import (
	"context"
	"database/sql"
	"encoding/binary"

	"github.com/leecorp-labs/PolyCipherLite/codec"
)

// sealedStore is the file layer plus two sealed columns, a (with a blind
// index) and b, through codec: what policy does for each value.
type sealedStore struct {
	*plainStore
	a, b *codec.Column
}

func openSealed(dir string) (store, error) {
	r, err := ring()
	if err != nil {
		return nil, err
	}
	p, err := openAEADWith(r, dir, "sealed.db")
	if err != nil {
		return nil, err
	}
	if _, err := p.pool.Exec(`ALTER TABLE t ADD COLUMN a_idx BLOB`); err != nil {
		return nil, err
	}
	a, err := codec.NewColumn(r, "t", "a")
	if err != nil {
		return nil, err
	}
	b, err := codec.NewColumn(r, "t", "b")
	return &sealedStore{plainStore: p, a: a, b: b}, err
}

func rowKey(id int64) []byte { return binary.BigEndian.AppendUint64(nil, uint64(id)) } // #nosec G115 -- ids are positive

func (s *sealedStore) get(ctx context.Context, id int64) error {
	var a, b []byte
	var c int64
	if err := s.pool.QueryRowContext(ctx, `SELECT a, b, c FROM t WHERE id = ?`, id).Scan(&a, &b, &c); err != nil {
		return err
	}
	return s.open(id, a, b)
}

func (s *sealedStore) open(id int64, a, b []byte) error {
	rk := rowKey(id)
	if _, err := s.a.Decrypt(a, rk); err != nil {
		return err
	}
	_, err := s.b.Decrypt(b, rk)
	return err
}

func (s *sealedStore) scan(ctx context.Context, from int64, n int) error {
	rows, err := s.pool.QueryContext(ctx, `SELECT id, a, b, c FROM t WHERE id >= ? ORDER BY id LIMIT ?`, from, n)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, c int64
		var a, b []byte
		if err := rows.Scan(&id, &a, &b, &c); err != nil {
			return err
		}
		if err := s.open(id, a, b); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (s *sealedStore) insertBatch(ctx context.Context, ids []int64) error {
	return inTx(ctx, s.pool, func(tx *sql.Tx) error {
		for _, id := range ids {
			rk := rowKey(id)
			a, err := s.a.Encrypt([]byte(text(id, "a")), rk)
			if err != nil {
				return err
			}
			idx, err := s.a.BlindIndex([]byte(text(id, "a")))
			if err != nil {
				return err
			}
			b, err := s.b.Encrypt([]byte(text(id, "b")), rk)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO t (id, a, b, c, a_idx) VALUES (?, ?, ?, ?, ?)`, id, a, b, id, idx); err != nil {
				return err
			}
		}
		return nil
	})
}

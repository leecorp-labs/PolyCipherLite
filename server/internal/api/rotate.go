package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/instance"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Key rotation and re-encryption (ARCHITECTURE D38), for administrators:
//
//   - POST /v1/[db/{db}/]tables/{table}/rotate gives the table new keys,
//     used by every value written from then on;
//   - POST .../reencrypt seals again values under older keys, for up to 20
//     seconds; call it until "done";
//   - GET .../reencrypt counts the values still under older keys.
//
// Changing a user's grants rotates every table whose keys the user may no
// longer decrypt.

func (s *server) rotateTable(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	s.keysOp(w, r, rt, "rotate", func(db, table, user string) (any, error) {
		if rt.RotateTable == nil {
			return nil, errNotSupported
		}
		return map[string]string{"database": db, "table": table}, rt.RotateTable(r.Context(), db, table, user)
	})
}

func (s *server) reencryptTable(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	s.keysOp(w, r, rt, "reencrypt", func(db, table, user string) (any, error) {
		if rt.Reencrypt == nil {
			return nil, errNotSupported
		}
		return rt.Reencrypt(r.Context(), db, table, user)
	})
}

func (s *server) pendingValues(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	s.keysOp(w, r, rt, "pending", func(db, table, _ string) (any, error) {
		if rt.PendingValues == nil {
			return nil, errNotSupported
		}
		n, err := rt.PendingValues(r.Context(), db, table)
		return map[string]int{"pending": n}, err
	})
}

// keysOp runs one administrator operation on the keys of a table.
func (s *server) keysOp(w http.ResponseWriter, r *http.Request, rt *state.Runtime, op string, fn func(db, table, user string) (any, error)) {
	sess, ok := s.adminSession(w, r, rt, op)
	if !ok {
		return
	}
	base, ok := s.database(w, r, rt)
	if !ok {
		return
	}
	table := r.PathValue("table")
	out, err := fn(base.Name, table, sess.User)
	s.record(r, sess, access{event: "admin." + op, table: base.GrantKey(table), err: err})
	if err != nil {
		s.adminFail(w, r, err)
		return
	}
	s.reply(w, http.StatusOK, out)
}

// rotateRevoked rotates the tables of revoked purposes and returns the
// tables rotated and those whose keys are in the keyring file (rotate them
// offline).
func rotateRevoked(ctx context.Context, rt *state.Runtime, revoked []string, by string) (done, offline []string, err error) {
	done, offline = []string{}, []string{}
	if rt.RotateTable == nil {
		return done, offline, nil
	}
	for _, ref := range revokedTables(rt, revoked) {
		rerr := rt.RotateTable(ctx, ref.db, ref.table, by)
		switch {
		case errors.Is(rerr, instance.ErrKeysInFile):
			offline = append(offline, ref.grant)
		case rerr != nil:
			err = errors.Join(err, rerr)
		default:
			done = append(done, ref.grant)
		}
	}
	return done, offline, err
}

type tableRef struct{ db, table, grant string }

// revokedTables maps purposes to the tables they belong to, once each.
func revokedTables(rt *state.Runtime, purposes []string) []tableRef {
	want := map[string]bool{}
	for _, p := range purposes {
		if t, ok := serverkeys.PurposeTable(p); ok {
			want[t] = true
		}
	}
	var out []tableRef
	for _, name := range rt.Names() {
		d, _ := rt.Database(name)
		for _, t := range d.Policy.Tables {
			if g := d.GrantKey(t.Name); want[g] {
				out = append(out, tableRef{db: name, table: t.Name, grant: g})
				delete(want, g)
			}
		}
	}
	return out
}

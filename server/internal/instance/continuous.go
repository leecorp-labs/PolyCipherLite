package instance

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
)

// The continuous anchor file holds two lines: the previous and the current
// anchor (aeadvfs.ContinuousAnchor text). After a crash during a commit the
// database matches either; otherwise only the current one.

// startContinuous checks db against the file and keeps it up to date. A
// missing file starts a new chain (audited); an empty path does nothing.
func startContinuous(ctx context.Context, db *sql.DB, path string, log *audit.Log) (*aeadvfs.Continuous, error) {
	if path == "" {
		return nil, nil
	}
	want, err := readContinuous(path)
	if errors.Is(err, os.ErrNotExist) {
		log.Write(audit.Record{Event: "anchor.continuous_new", Severity: "security", Detail: path,
			Error: "no continuous anchor yet: the current file is trusted as it is"})
		err = nil
	}
	if err != nil {
		return nil, err
	}
	store := func(prev, next aeadvfs.ContinuousAnchor) error { return writeContinuous(path, prev, next) }
	c, err := aeadvfs.StartContinuous(ctx, db, store, want...)
	if err != nil {
		return nil, err
	}
	cur := c.Anchor()
	if err := writeContinuous(path, cur, cur); err != nil {
		c.Stop()
		return nil, err
	}
	return c, nil
}

func readContinuous(path string) ([]aeadvfs.ContinuousAnchor, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- anchor file from the operator's configuration
	if err != nil {
		return nil, err
	}
	lines := bytes.Fields(raw)
	if len(lines) != 2 {
		return nil, fmt.Errorf("instance: continuous anchor file %s: want two lines", path)
	}
	out := make([]aeadvfs.ContinuousAnchor, 2)
	for i, l := range lines {
		if err := out[i].UnmarshalText(l); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func writeContinuous(path string, prev, next aeadvfs.ContinuousAnchor) error {
	a, _ := prev.MarshalText()
	b, _ := next.MarshalText()
	return writeAtomic(path, []byte(string(a)+"\n"+string(b)+"\n"))
}

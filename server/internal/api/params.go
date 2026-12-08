package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ncruces/go-sqlite3"
)

// Parameters of named queries: only ":name" parameters, bound by name, so
// a client sends values and never SQL.

var (
	errParamStyle = errors.New("api: parameters must be written :name")
	errParams     = errors.New("api: parameters missing or unknown")
)

// paramNames returns the ":name" parameters of stmt, each once, in order.
func paramNames(stmt *sqlite3.Stmt) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	for i := 1; i <= stmt.BindCount(); i++ {
		raw := stmt.BindName(i)
		name, ok := strings.CutPrefix(raw, ":")
		if !ok || name == "" {
			return nil, fmt.Errorf("%w (found %q)", errParamStyle, raw)
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names, nil
}

// bindArgs binds args by name; every parameter needs a value.
func bindArgs(stmt *sqlite3.Stmt, args map[string]any) error {
	for i := 1; i <= stmt.BindCount(); i++ {
		v, ok := args[strings.TrimPrefix(stmt.BindName(i), ":")]
		if !ok {
			return errParams
		}
		if err := bindValue(stmt, i, v); err != nil {
			return err
		}
	}
	return nil
}

func bindValue(stmt *sqlite3.Stmt, i int, v any) error {
	switch x := v.(type) {
	case nil:
		return stmt.BindNull(i)
	case string:
		return stmt.BindText(i, x)
	case []byte:
		return stmt.BindBlob(i, x)
	case bool:
		return stmt.BindBool(i, x)
	case int64:
		return stmt.BindInt64(i, x)
	case float64:
		return stmt.BindFloat(i, x)
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return stmt.BindInt64(i, n)
		}
		f, err := x.Float64()
		if err != nil {
			return errValue
		}
		return stmt.BindFloat(i, f)
	}
	return errValue
}

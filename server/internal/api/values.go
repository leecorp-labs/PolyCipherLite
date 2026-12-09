package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/policy"
)

var errValue = errors.New("api: unsupported JSON value")

// decodeJSON reads one JSON object into v with numbers kept exact and no
// unknown fields.
func decodeJSON(body io.Reader, v any) error {
	dec := json.NewDecoder(body)
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %w", errValue, err) // a bad body is the client's error (400), never a 500
	}
	if dec.More() {
		return errValue
	}
	return nil
}

// fromJSON converts a JSON value to the Go types policy accepts: string,
// int64 (whole numbers), float64, bool and nil. Objects and arrays are
// refused.
func fromJSON(v any) (any, error) {
	switch x := v.(type) {
	case nil, string, bool:
		return x, nil
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i, nil
		}
		f, err := x.Float64()
		if err != nil {
			return nil, errValue
		}
		return f, nil
	}
	return nil, errValue
}

// rowFromJSON converts every value of a JSON object.
func rowFromJSON(in map[string]any) (policy.Row, error) {
	row := make(policy.Row, len(in))
	for k, v := range in {
		gv, err := fromJSON(v)
		if err != nil {
			return nil, err
		}
		row[k] = gv
	}
	return row, nil
}

// toJSON converts a value read through policy for the response: bytes as
// base64, times as RFC 3339.
func toJSON(v any) any {
	switch x := v.(type) {
	case []byte:
		return base64.StdEncoding.EncodeToString(x)
	case time.Time:
		return x.UTC().Format(time.RFC3339Nano)
	}
	return v
}

func rowToJSON(row policy.Row) map[string]any {
	out := make(map[string]any, len(row))
	for k, v := range row {
		out[k] = toJSON(v)
	}
	return out
}

// keyFromPath reads the row key from the URL: an integer for AutoIncrement
// tables, otherwise the text as given.
func keyFromPath(raw string, t policy.Table) (any, error) {
	if !t.AutoIncrement {
		return raw, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return nil, errValue
	}
	return n, nil
}

// encodeCursor and decodeCursor carry the position in a result list.
func encodeCursor(n int) string { return base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(n))) }

func decodeCursor(c string) (int, error) {
	if c == "" {
		return 0, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return 0, errValue
	}
	n, err := strconv.Atoi(string(bytes.TrimSpace(b)))
	if err != nil || n < 0 {
		return 0, errValue
	}
	return n, nil
}

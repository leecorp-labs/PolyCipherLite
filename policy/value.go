package policy

import (
	"encoding/binary"
	"fmt"
	"math"
	"time"
)

// Plain values are encoded with a one-byte type tag before encryption, so
// they decode to the same Go type, and so the blind index of 7 differs from
// the blind index of "7".
const (
	tagString = 's'
	tagBytes  = 'b'
	tagInt    = 'i'
	tagFloat  = 'f'
	tagBool   = 'B'
	tagTime   = 't'
)

// encode returns the tagged encoding of v. Supported: string, []byte, int,
// int32, int64, float64, bool and time.Time (stored in UTC, nanoseconds).
func encode(v any) ([]byte, error) {
	switch x := v.(type) {
	case string:
		return append([]byte{tagString}, x...), nil
	case []byte:
		return append([]byte{tagBytes}, x...), nil
	case int:
		return encodeInt(int64(x)), nil
	case int32:
		return encodeInt(int64(x)), nil
	case int64:
		return encodeInt(x), nil
	case float64:
		return binary.BigEndian.AppendUint64([]byte{tagFloat}, math.Float64bits(x)), nil
	case bool:
		if x {
			return []byte{tagBool, 1}, nil
		}
		return []byte{tagBool, 0}, nil
	case time.Time:
		b, err := x.UTC().MarshalBinary()
		return append([]byte{tagTime}, b...), err
	}
	return nil, fmt.Errorf("%w: %T", ErrValueType, v)
}

func encodeInt(x int64) []byte {
	return binary.BigEndian.AppendUint64([]byte{tagInt}, uint64(x)) //nolint:gosec // G115: two's complement round trip, decoded back to int64
}

// decode reverses encode; integers come back as int64.
func decode(b []byte) (any, error) {
	if len(b) == 0 {
		return nil, ErrValueType
	}
	body := b[1:]
	switch b[0] {
	case tagString:
		return string(body), nil
	case tagBytes:
		return append([]byte(nil), body...), nil
	case tagTime:
		var t time.Time
		if err := t.UnmarshalBinary(body); err != nil {
			return nil, ErrValueType
		}
		return t, nil
	}
	return decodeFixed(b[0], body)
}

// decodeFixed decodes the fixed-size types.
func decodeFixed(tag byte, body []byte) (any, error) {
	switch {
	case tag == tagInt && len(body) == 8:
		return int64(binary.BigEndian.Uint64(body)), nil //nolint:gosec // G115: two's complement round trip of encodeInt
	case tag == tagFloat && len(body) == 8:
		return math.Float64frombits(binary.BigEndian.Uint64(body)), nil
	case tag == tagBool && len(body) == 1:
		return body[0] == 1, nil
	}
	return nil, ErrValueType
}

// Package codec encrypts single values for SQLite columns and cells, on the
// application side, before SQL: SQLite and the file layer only ever see the
// ciphertext. It does not depend on the SQLite driver (ARCHITECTURE D4).
//
// A Column is bound to one table and column, and takes its keys from the
// keyring purpose "column:<table>.<column>". Every value is bound to its row
// key (for example the primary key) through the associated data, so a
// ciphertext copied to another row or column fails to decrypt.
//
// Sealed value format, version 1 (47 bytes of overhead):
//
//	"PC" | version (1) | key id (4, little endian) | nonce (24) | ciphertext | tag (16)
//
// Values sealed before a key rotation still decrypt with the key id they
// carry; Reencrypt moves them to the active key.
package codec

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/leecorp-labs/PolyCipherLite/internal/aeadcache"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	version    = 1
	headerSize = len(magic) + 1 + 4
	nonceSize  = chacha20poly1305.NonceSizeX
	tagSize    = chacha20poly1305.Overhead
	// Overhead is the size added to every value.
	Overhead = headerSize + nonceSize + tagSize

	magic      = "PC"
	aadPrefix  = "pcl-codec/1"
	labelAEAD  = "codec/value-aead"
	labelIndex = "codec/blind-index"
)

// Errors returned by the package. They are part of the API.
var (
	// ErrTampered means the value was altered, moved to another row or
	// column, or sealed with another keyring.
	ErrTampered = errors.New("codec: value failed authentication")
	// ErrFormat means the bytes are not a sealed value of a known version.
	ErrFormat = errors.New("codec: not a sealed value")
)

// Column encrypts the values of one column.
type Column struct {
	table, column string
	aeads         *aeadcache.Cache
	indexLabel    string // derivation label of the blind-index key
}

// NewColumn returns the codec of table.column. Names follow the keyring
// purpose syntax (lowercase); the purpose "column:<table>.<column>" must
// already have a key (keyring.Rotate).
func NewColumn(r *keyring.Keyring, table, column string) (*Column, error) {
	if r == nil {
		return nil, errors.New("codec: nil keyring")
	}
	purpose := Purpose(table, column)
	if _, err := r.ActiveID(purpose); err != nil {
		return nil, err
	}
	return &Column{table: table, column: column, aeads: aeadcache.New(r, purpose, labelAEAD), indexLabel: labelIndex}, nil
}

// Purpose returns the keyring purpose that holds the keys of table.column.
func Purpose(table, column string) string { return "column:" + table + "." + column }

// aad binds a value to its table, column, row and key id. Each field is
// length-prefixed, so ("ab","c") and ("a","bc") never collide.
func (c *Column) aad(rowKey []byte, id uint32) []byte {
	out := make([]byte, 0, len(aadPrefix)+len(c.table)+len(c.column)+len(rowKey)+16)
	out = append(out, aadPrefix...)
	for _, f := range [][]byte{[]byte(c.table), []byte(c.column), rowKey} {
		out = binary.LittleEndian.AppendUint32(out, uint32(len(f))) //nolint:gosec // G115: names and keys are far below 4 GiB
		out = append(out, f...)
	}
	return binary.LittleEndian.AppendUint32(out, id)
}

// Encrypt seals plaintext for the row identified by rowKey with the active
// key. Two encryptions of the same value differ (random nonce).
func (c *Column) Encrypt(plaintext, rowKey []byte) ([]byte, error) {
	id, a, err := c.aeads.Active()
	if err != nil {
		return nil, err
	}
	out := make([]byte, headerSize+nonceSize, Overhead+len(plaintext))
	copy(out, magic)
	out[len(magic)] = version
	binary.LittleEndian.PutUint32(out[len(magic)+1:], id)
	nonce := out[headerSize:]
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return a.Seal(out, nonce, plaintext, c.aad(rowKey, id)), nil
}

// Decrypt opens a value sealed by Encrypt for the same row key.
func (c *Column) Decrypt(sealed, rowKey []byte) ([]byte, error) {
	id, err := KeyID(sealed)
	if err != nil {
		return nil, err
	}
	a, err := c.aeads.Get(id)
	if err != nil {
		return nil, ErrTampered
	}
	nonce := sealed[headerSize : headerSize+nonceSize]
	plain, err := a.Open(nil, nonce, sealed[headerSize+nonceSize:], c.aad(rowKey, id))
	if err != nil {
		return nil, ErrTampered
	}
	return plain, nil
}

// Reencrypt decrypts sealed and, if it was not sealed with the active key,
// seals it again with the active key. It reports whether the value changed.
func (c *Column) Reencrypt(sealed, rowKey []byte) ([]byte, bool, error) {
	id, err := KeyID(sealed)
	if err != nil {
		return nil, false, err
	}
	active, err := c.aeads.Keyring().ActiveID(c.aeads.Purpose())
	if err != nil {
		return nil, false, err
	}
	plain, err := c.Decrypt(sealed, rowKey)
	if err != nil {
		return nil, false, err
	}
	defer clear(plain)
	if id == active {
		return sealed, false, nil
	}
	out, err := c.Encrypt(plain, rowKey)
	return out, err == nil, err
}

// BlindIndex returns HMAC-SHA-256 of plaintext under a key of this column,
// for equality search (store it in its own indexed column and query with
// WHERE idx = ?). It is deterministic: equal values give equal indexes, which
// reveals repetitions. It uses key id 1, so it stays stable across rotations.
func (c *Column) BlindIndex(plaintext []byte) ([]byte, error) {
	first, err := c.aeads.Keyring().Lookup(c.aeads.Purpose(), 1)
	if err != nil {
		return nil, err
	}
	key, err := first.Derive(c.indexLabel, sha256.Size)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	mac := hmac.New(sha256.New, key)
	mac.Write(plaintext)
	return mac.Sum(nil), nil
}

// ActivePrefix returns the first bytes of every value sealed with the active
// key, so a query can find the others without opening them:
// substr(col, 1, len(prefix)) <> prefix.
func (c *Column) ActivePrefix() ([]byte, error) {
	id, err := c.aeads.Keyring().ActiveID(c.aeads.Purpose())
	if err != nil {
		return nil, err
	}
	return binary.LittleEndian.AppendUint32(append([]byte(magic), version), id), nil
}

// KeyID returns the key id a sealed value carries, or ErrFormat.
func KeyID(sealed []byte) (uint32, error) {
	if !IsSealed(sealed) {
		return 0, ErrFormat
	}
	return binary.LittleEndian.Uint32(sealed[len(magic)+1:]), nil
}

// IsSealed reports whether b looks like a sealed value of a known version.
// It does not authenticate b; use it to tell sealed cells from plaintext
// cells in a column where only some cells are encrypted.
func IsSealed(b []byte) bool {
	return len(b) >= Overhead && bytes.HasPrefix(b, []byte(magic)) && b[len(magic)] == version
}

# D10. Column and cell encryption: `codec`

- **Stage:** 4 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- One `Column` per table and column, keys from the purpose
  `column:<table>.<column>`; encryption happens in the application, before
  SQL, so SQLite and the file layer only see ciphertext.
- Sealed value: `"PC" | version | key id (4) | nonce (24) | ciphertext | tag
  (16)`, 47 bytes of overhead, XChaCha20-Poly1305 with a random nonce (equal
  values give different ciphertexts).
- Associated data: length-prefixed table, column and row key (e.g. the
  primary key), then the key id. A value moved to another row, column, table
  or keyring fails with `ErrTampered`; a malformed one with `ErrFormat`.
- A cell is a value of a column encrypted selectively; `IsSealed` tells
  sealed cells from plaintext ones (without authenticating).
- Rotation: values decrypt with the key id they carry; `Reencrypt` moves a
  value to the active key and reports whether it changed (lazy migration).
- `BlindIndex`: HMAC-SHA-256 keyed from key id 1 of the column, for equality
  search in its own indexed column; stable across rotations, and it reveals
  which rows hold equal values. Deterministic encryption (AES-SIV) was not
  adopted: `x/crypto` has none, and the blind index keeps the value itself
  randomized.
- Limits: the row key must not change after the value is written (re-encrypt
  on change); ORDER BY, LIKE and range queries on encrypted columns are not
  possible.

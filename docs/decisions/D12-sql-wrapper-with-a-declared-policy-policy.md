# D12. SQL wrapper with a declared policy: `policy`

- **Stage:** 6 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- A `Policy` lists tables: plaintext row key, encrypted columns (per-column
  key or `TableKey`), optional blind-index column per encrypted column.
  `Validate` restricts identifiers to `[a-z][a-z0-9_]`, so SQL is built only
  from validated, quoted names; every value is a bound parameter.
- `Insert`, `Get`, `FindBy`, `Update`, `Delete` and `CreateTables` take plain
  Go values (string, []byte, integers, float64, bool, time.Time, nil); a
  one-byte type tag keeps the type through encryption and separates the
  blind index of `7` from that of `"7"`. `FindBy` confirms index matches
  after decryption. NULL stays NULL (visible as such; NON-GOALS).
- Access is the keyring: `New(db, policy, keyring)` builds codecs only for
  the purposes the keyring holds. An encrypted column without a key can be
  neither read nor written (`ErrNoAccess`), and each refusal is reported to
  `WithAudit`. `Readable` tells the caller in advance.
- Multiple users: each user gets a keyring from `keyring.Share` with only
  the purposes they may use, sealed with their own passphrase; the same
  database serves every user, each seeing only their columns. Revocation in
  the library = rotate the purpose and re-encrypt, since shared copies keep
  their keys; the server also revokes per-user access ids ([D29](D29-revocation-by-access-id.md)).
- The row key is the relational key (the primary key value) bound into the
  associated data; it is not a cryptographic key. Changing it would orphan
  the row's encrypted values, so `Update` refuses it.
- `AutoIncrement` tables (`INTEGER PRIMARY KEY AUTOINCREMENT`): `Insert`
  without a key inserts the plaintext columns, reads the key SQLite assigned,
  seals the encrypted columns with it and writes them, in one transaction; a
  refusal or error leaves no row.

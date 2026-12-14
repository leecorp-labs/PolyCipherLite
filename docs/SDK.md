# PolyCipherLite as a Go library (SDK)

How the library works and how to use it in Go code. To run the server or
the command-line tool instead, see [USAGE.md](USAGE.md). Design decisions
and their reasons are in [ARCHITECTURE.md](../ARCHITECTURE.md).

```sh
go get github.com/leecorp-labs/PolyCipherLite
```

While the repository is private, `go get` needs your GitHub access and
`GOPRIVATE=github.com/leecorp-labs/*`.

## How it works

SQLite never sees a key. Encryption happens below it, in the file layer
(a VFS that seals every page), and above it, in the value layer (columns
sealed by the application before the SQL). Every key comes from one
keyring, by purpose.

| Layer | What it protects | Where encryption happens | Package |
|---|---|---|---|
| Database file | Whole file, including schema, indexes, free pages, journal and WAL | VFS (page level), in Go | `aeadvfs` |
| Another file | A table that needs its own file key, in its own attached file | VFS | `aeadvfs` (`Attach`) |
| Column / cell | Individual values, unreadable even with the database open | Application side, before SQL | `codec` |
| Declared tables | Which columns are sealed, who holds which key | Application side | `policy` |

The layers are independent and can be combined. File encryption protects the
database at rest. Value encryption also protects data from whoever holds an
open connection without the right key.

Purposes name the keys: `file:<db>` for a database file, `column:<table>.<column>`
for a column, `table:<table>` for a whole table. A user receives only the
purposes they may use (`keyring.Share`).

## Keyring

```go
r := keyring.New(keyring.WithObserver(audit)) // audit receives every action
k, _ := r.Rotate("column:users.email")         // new active key, id 1
sealed, _ := r.SealWithPassphrase(pass)         // store sealed anywhere

r2, err := keyring.OpenWithPassphrase(sealed, pass) // keyring.ErrWrongKey on a bad passphrase
old, _ := r2.Lookup("column:users.email", k.ID())   // keys survive rotation

user, _ := r.Share([]string{"column:users.email"})   // a new keyring with some purposes
_ = r.Import(other, []string{"column:notes.body"})    // copy purposes into an open keyring
_ = r.Merge(newer, []string{"column:notes.body"})     // add newer keys of held purposes
due := r.OlderThan(90 * 24 * time.Hour)               // purposes whose active key is old or undated
```

## One keyring or several

What opens what, step by step. The whole flow, with every step checked, is
[examples/users](../examples/users/main.go) (run by the tests).

| You need | Keyrings | Who holds the file key |
|---|---|---|
| One program, everyone sees everything | one: the file key and every column key | the program |
| One program serving people who see different columns | the program's (all keys) and one per person with only their column keys | the program: it opens the file; each person's `policy.DB` uses their keyring |
| A person opening the database alone (another process, a copy) | theirs must include the file key | that person too: with it they read the schema and every plaintext column |

1. **Create** the program's keyring once: `Rotate` the file purpose and one
   purpose per encrypted column (or one per table with `TableKey`: then one
   key opens every encrypted column of that table).
2. **Seal** each keyring before storing it, apart from the database:
   - `SealWithPassphrase` (Argon2id; `WithArgon2Params` sets the cost);
   - pass `WithPepper(secret)` to `keyring.New` (or `Share`) and to
     `OpenWithPassphrase` to need a second secret kept elsewhere: the
     passphrase and the pepper open it together, neither alone;
   - or `Seal(w)` with a `Wrapper`, for example `NewKeyWrapper(kek)` with a
     key from your KMS or HSM, and no passphrase.
3. **Give a person access**: `p, _ := app.Share([]string{"column:patients.name"})`,
   sealed with that person's passphrase. Opened, it is passed to
   `policy.New(db, policy, p)`.
4. **What a person without a key sees**: `Get`, `FindBy` and `Scan` refuse
   or leave out that column (`policy.ErrNoAccess`, reported to `WithAudit`);
   plain SQL over the open file returns sealed bytes, never the value.
5. **Rotate**: `app.Rotate(purpose)`, save the program's keyring, then give
   the new key to whoever holds the purpose:
   `next, _ := app.Share([]string{purpose}); person.Merge(next, []string{purpose})`
   and seal their keyring again. Until then they open the older values but
   not the new ones.
6. **Take access away**: rotate the purpose, re-encrypt the values
   (`ReencryptBatch` until `Done`) and do not give that person the new key;
   the key they kept then opens nothing.
7. **More databases**: one file purpose per database (`file:<db>`); set
   `Policy.Namespace` so two databases with the same table names never share
   column keys (`column:<ns>.<table>.<column>`); a table that needs its own
   file key goes in an attached file (`aeadvfs.Attach`).

## File layer

```go
r := keyring.New()
r.Rotate("file:app")                                // key for this database file
aeadvfs.Register("app", r, "file:app")              // one purpose per database
db, err := aeadvfs.Open("app.db", "app", func(c *sqlite3.Conn) error {
	return c.Exec(`PRAGMA journal_mode=WAL; PRAGMA temp_store=memory`)
})
// An altered page fails with sqlite3.IOERR_DATA instead of returning data.

a, _ := aeadvfs.ComputeAnchor(ctx, db)  // store outside the database
err = aeadvfs.VerifyAnchor(ctx, db, a)  // ErrAnchorMismatch after a rollback

// file key: pages written from now on use the new key; RekeyPages moves the
// rest while the database stays in use (Rekey when quiet, with an anchor)
r.Rotate("file:app")
err = aeadvfs.RekeyPages(ctx, db)
```

Full-text search (FTS5) runs on an encrypted file: register the extension
on each connection; its index pages are sealed like any other page. It
indexes plain columns only: a column sealed by `codec` holds ciphertext.

```go
import "github.com/ncruces/go-sqlite3/ext/fts5"

db, err := aeadvfs.Open("app.db", "app", func(c *sqlite3.Conn) error {
	if err := c.Exec(`PRAGMA journal_mode=WAL`); err != nil {
		return err
	}
	return fts5.Register(c)
})
db.Exec(`CREATE VIRTUAL TABLE notes USING fts5(body)`)
```

## Another file attached (ATTACH)

A table that needs its own file key lives in its own database file, with
its own purpose. `ATTACH` adds that file to the connection; its tables are
then reachable as `sal.<table>`, and one query joins both files, each still
sealed with its own key:

```go
aeadvfs.Register("app", r, "file:app")
aeadvfs.Register("sal", r, "file:sal") // one keyring, two purposes
db, err := aeadvfs.Open("app.db", "app", func(c *sqlite3.Conn) error {
	return aeadvfs.Attach(c, "sal", "sal.db", "sal") // on every connection
})
// SELECT p.name, s.amount FROM people p JOIN sal.salaries s ON s.person = p.id
```

Anchor, back up and restore each file on its own (open `sal.db` with the
`sal` VFS, or `pclite ... --db sal.db --purpose file:sal`).

## Backup and restore

A rollback of the whole storage is accepted only as a declared restore:

```go
opts := aeadvfs.BackupOptions{VFS: "app", Audit: audit}
b, err := aeadvfs.Backup(ctx, db, "app-backup.db", opts) // keep b with the backup

a, err := aeadvfs.Restore(ctx, db, "app-backup.db", b, opts)
// Refuses a tampered, swapped or missing backup and leaves db unchanged.
// On success, store a: it replaces the previous anchor of db.
```

## Export and import

```go
// Re-key: copy into a file sealed by another registration (another purpose).
a, err := aeadvfs.Export(ctx, db, "app-v2.db", aeadvfs.ExportOptions{To: "app-v2", Audit: audit})
// Bring an existing plain SQLite file in (the source is not modified).
a, err = aeadvfs.Import(ctx, db, "legacy.db", "", audit)
```

## Column and cell encryption

```go
r.Rotate(codec.Purpose("users", "email"))
email, _ := codec.NewColumn(r, "users", "email")

sealed, _ := email.Encrypt([]byte("alice@example.com"), []byte(id)) // bound to row id
idx, _ := email.BlindIndex([]byte("alice@example.com"))            // for WHERE email_idx = ?
plain, err := email.Decrypt(sealed, []byte(id))                    // codec.ErrTampered if moved or altered
```

A whole table under one key:

```go
r.Rotate(codec.TablePurpose("patients"))
patients, _ := codec.NewTable(r, "patients")
diagnosis, _ := patients.Column("diagnosis") // same key, own associated data and index
```

A complete example with SQLite is in [codec/example_test.go](../codec/example_test.go).

## Policy wrapper and per-user access

```go
p := policy.Policy{Tables: []policy.Table{{
	Name: "users", RowKey: "id",
	Columns: []policy.Column{
		{Name: "email", Encrypted: true, Index: "email_idx"},
		{Name: "salary", Encrypted: true},
		{Name: "nickname"},
	},
}}}
support, _ := admin.Share([]string{codec.Purpose("users", "email")}) // this user's keys
d, _ := policy.New(db, p, support, policy.WithAudit(audit))
rows, _ := d.FindBy(ctx, "users", "email", "alice@example.com", "email", "nickname")
_, err := d.Get(ctx, "users", 1, "salary") // policy.ErrNoAccess, audited
```

After a rotation, new values use the new key and older ones keep theirs.
The library re-encrypts only when called, a few rows per transaction,
while the table stays in use. Save the keyring **before** using the new key:

```go
next, _ := r.Share(r.Purposes())
next.Rotate(codec.Purpose("users", "salary"))
save(next)                       // sealed, on disk
r.Merge(next, next.Purposes())   // only now is the new key used

for b := (policy.Batch{}); !b.Done; {
	// each value is verified before the commit; b.Unreadable ones are left alone
	if b, err = d.ReencryptBatch(ctx, "users", b.Next, 500); err != nil {
		return err // nothing of this batch was written; call again later
	}
}
left, _ := d.PendingValues(ctx, "users") // values still under older keys
check, _ := d.CheckTable(ctx, "users")   // opens every value and checks its blind index
```

## Many writers: a queue and background checkpoints

With several goroutines writing, two things make some writes wait seconds
([D41](decisions/D41-background-checkpoints-and-write-queue.md)): SQLite
runs the WAL checkpoint inside whichever commit passes 1,000 pages, and
writers take the lock in no order. Turn off the inline checkpoint, run it in
the background, and queue the writes of the database:

```go
db, _ := aeadvfs.Open("app.db", "app", func(c *sqlite3.Conn) error {
	return c.Exec("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; " + aeadvfs.NoAutoCheckpoint)
})
q := &policy.WriteQueue{}                       // one per database file
d, _ := policy.New(db, p, ring, policy.WithWriteQueue(q))
cp, _ := aeadvfs.StartCheckpointer(db, "app.db", q, aeadvfs.CheckpointSettings{
	Every:     time.Second, // passive checkpoint
	SoftLimit: 64 << 20,    // above it, truncate the WAL when no reader holds it
	HardLimit: 1 << 30,     // above it, hold the writers and truncate (up to 5 s)
})
defer cp.Stop()
cp.Set(aeadvfs.CheckpointSettings{Every: 500 * time.Millisecond}) // change while running
st := cp.Stats()                                                   // WAL size, frames behind, counts
q.SetOn(false)                                                     // off: writes run at once
```

Measured with 8 writers and 4 readers: the longest wait fell from 11 s to
about 100 ms, and p99 to 2 to 4 ms with the queue. The queue serves one
process: another program writing the same file is not queued. The whole program, with links between tables
and eight writers, is [examples/writers](../examples/writers/main.go) (run
by the tests).

## Links between tables

A column with `References` holds the row key of another table of the same
policy ([D44](decisions/D44-links-between-tables.md)). `Insert` and
`Update` refuse a value that is not a row key of that table
(`policy.ErrLinkTarget`).

```go
p := policy.Policy{Tables: []policy.Table{
	{Name: "patients", RowKey: "id", AutoIncrement: true, Columns: []policy.Column{{Name: "name", Encrypted: true}}},
	{Name: "visits", RowKey: "id", Columns: []policy.Column{
		{Name: "patient_id", References: "patients"},                                   // link by id
		{Name: "patient", Encrypted: true, Index: "patient_idx", References: "patients"}, // blind link
	}},
}}
rows, _ := d.FindBy(ctx, "visits", "patient", int64(1)) // the visits of patient 1, through the blind index
```

A plaintext link is also a SQL foreign key, so joins are direct; SQLite
enforces it, refusing to delete a row others point to, only on connections
with `PRAGMA foreign_keys=ON` (`aeadvfs.Open(path, vfs, func(c *sqlite3.Conn)
error { return c.Exec("PRAGMA foreign_keys=ON") })`). A blind link keeps
the target sealed: without the column key nobody sees which row it points
to; deleting the target is not checked.

## Reading a whole table

`Scan` reads every row of a table in batches, with the values the keyring
opens; a value it cannot open (no key, or damaged) is named instead of
stopping the read. `pclited extract` uses it to write a whole instance in
clear ([D46](decisions/D46-extraction-for-recovery.md)).

```go
err := d.Scan(ctx, "users", func(row policy.Row, unreadable []string) error {
	return enc.Encode(row) // unreadable: the columns left out of this row
})
```

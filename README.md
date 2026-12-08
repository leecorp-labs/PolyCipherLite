# PolyCipherLite

Layered encryption for SQLite in pure Go (no CGO).

> **Status:** early development. Keyring, file layer, column/cell/table
> encryption and the policy wrapper exist. Not reviewed by third parties: do not use it to protect
> real data yet. See [ROADMAP.md](ROADMAP.md).

## Layers

| Layer | What it protects | Where encryption happens |
|---|---|---|
| Database file | Whole file, including schema, indexes, free pages, journal and WAL | VFS (page level), in Go |
| Table | One table, in a separate attached file with its own key, or each row as a blob | VFS or application side |
| Column / cell | Individual values, unreadable even with the database open | Application side, before SQL |

The layers are independent and can be combined. File encryption protects the
database at rest. Value encryption also protects data from whoever holds an
open connection without the right key. Design details are in
[ARCHITECTURE.md](ARCHITECTURE.md).

## Keyring (available)

```go
r := keyring.New(keyring.WithObserver(audit)) // audit receives every action
k, _ := r.Rotate("column:users.email")         // new active key, id 1
sealed, _ := r.SealWithPassphrase(pass)         // store sealed anywhere

r2, err := keyring.OpenWithPassphrase(sealed, pass) // keyring.ErrWrongKey on a bad passphrase
old, _ := r2.Lookup("column:users.email", k.ID())   // keys survive rotation
```

## File layer (available)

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
```

### Another file attached (ATTACH)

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

### Backup and restore

A rollback of the whole storage is accepted only as a declared restore:

```go
opts := aeadvfs.BackupOptions{VFS: "app", Audit: audit}
b, err := aeadvfs.Backup(ctx, db, "app-backup.db", opts) // keep b with the backup

a, err := aeadvfs.Restore(ctx, db, "app-backup.db", b, opts)
// Refuses a tampered, swapped or missing backup and leaves db unchanged.
// On success, store a: it replaces the previous anchor of db.
```

### Export and import

```go
// Re-key: copy into a file sealed by another registration (another purpose).
a, err := aeadvfs.Export(ctx, db, "app-v2.db", aeadvfs.ExportOptions{To: "app-v2", Audit: audit})
// Bring an existing plain SQLite file in (the source is not modified).
a, err = aeadvfs.Import(ctx, db, "legacy.db", "", audit)
```

## Column and cell encryption (available)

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

A complete example with SQLite is in `codec/example_test.go`.

## Policy wrapper and per-user access (available)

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

## Command-line tool `pclite`

Runs from the final image (no shell inside; files in the `/data` volume):

```sh
docker compose run --rm pclite keyring init   --keyring /data/admin.keyring
docker compose run --rm pclite keyring rotate --keyring /data/admin.keyring --purpose file:app
docker compose run --rm pclite anchor --keyring /data/admin.keyring --purpose file:app --db /data/app.db
docker compose run --rm pclite backup --keyring /data/admin.keyring --purpose file:app --db /data/app.db --out /data/app.bak
```

After a rotation, `pclite rekey --policy policy.json` moves pages and sealed
values to the active keys; `pclite keyring retire --purpose P --id N --db
...` then removes an old key once nothing uses it (key 1 stays: it derives
the anchor and the blind indexes; ARCHITECTURE D26).

With the seal enabled (the server keyring of `pclited`), `backup` encrypts
the copy with the seal key and `restore` needs the sealed keyring;
plaintext export is then refused (ARCHITECTURE D25).

Passphrases are read from the terminal without echo; for automation use
`--passphrase-fd 0` and send one passphrase per line on stdin
(`docker compose run --rm -T`). `pclite` without arguments lists every
command. Messages follow `PCLITE_LANG` (`pt-BR`, `en`).

## API server `pclited` (in development)

Stage 9 of the roadmap. It opens the instance (server keyring, database,
optional anchor check), serves TLS 1.3 (optional mTLS for a reverse proxy),
logs users in and serves the tables of `PCLITE_POLICY_FILE`. A user needs a
grant on the table (`read`, `write`, `delete`) and the key of each encrypted
column they touch. Settings are in `.env.example`.

### Try it

A throwaway instance from zero, with test certificates and test users. It
needs only Docker with Compose and `git`. It runs in its own Compose project
(`pclite-demo`), so it never touches the volumes of a real instance.

```sh
git clone https://github.com/leecorp-labs/PolyCipherLite.git && cd PolyCipherLite
export COMPOSE_PROJECT_NAME=pclite-demo
export PCLITE_POLICY_FILE=/data/policy.json
read -rsp "Demo passphrase: " DEMO_PASSPHRASE && export DEMO_PASSPHRASE  # bash; no quotes or backslashes

docker compose run --rm --build demo-setup    # certificates, keyring, policy, users
docker compose up -d --build pclited          # https://localhost:8443 (PCLITE_HOST_PORT changes the port)
docker compose run --rm demo-check            # end-to-end check; ends with "all passed"
```

`demo-setup` creates two users, both with the demo passphrase: `admin` (every
column, SQL console, named queries) and `reader` (reads `users`, without the
salary key). It refuses to run over an existing instance. The table is in
[examples/policy.json](examples/policy.json).

**Browser:** open <https://localhost:8443/console/> and sign in. The browser
warns about the certificate because the demo CA is not installed; accept it
for this test only.

**curl:** copy the CA first, then use the examples below.

```sh
docker compose cp pclited:/data/tls/ca.crt ca.crt
curl --cacert ca.crt https://localhost:8443/readyz
```

**Administration:** `pclite` on the demo volume, for example a backup:

```sh
docker compose run --rm -v pclite-demo_pclited-data:/data pclite backup \
  --keyring /data/server.keyring --purpose file:app --db /data/app.db --out /data/app.bak
```

**Problems:** `docker compose logs pclited`. Running `demo-check` five times
in 15 minutes blocks `reader`: each run makes one refused access on purpose
(access strikes).

**Clean up:** deletes the demo instance and all its data.

```sh
docker compose down -v
unset COMPOSE_PROJECT_NAME PCLITE_POLICY_FILE DEMO_PASSPHRASE
```

In a pipeline, set the same variables, run the three commands and always
finish with `docker compose down -v`; `demo-check` exits with an error when
any answer is not the expected one.

### Set up an instance

Prepare the server volume with `pclite`. Put your own certificate in
`/data/tls` (`server.crt`, `server.key`, readable by user 65532) and the
policy where `PCLITE_POLICY_FILE` points:

```sh
V="-v polycipherlite_pclited-data:/data"
docker compose run --rm $V pclite keyring init   --keyring /data/server.keyring
docker compose run --rm $V pclite keyring rotate --keyring /data/server.keyring --purpose file:app
docker compose run --rm $V pclite keyring rotate --keyring /data/server.keyring --purpose server:pepper
docker compose run --rm $V pclite keyring rotate --keyring /data/server.keyring --purpose column:users.email  # each encrypted column
docker compose run --rm $V pclite passfile --out /data/server.pass
docker compose run --rm $V pclite user add --keyring /data/server.keyring \
  --purpose column:users.email --name alice --users /data/users --grant users:write
docker compose up pclited
```

`POST /v1/login` takes the plain passphrase (below) or, safer, a one-time
exchange: `POST /v1/login/start` returns an X25519 key and `POST /v1/login`
takes the passphrase sealed for it and bound to the user (see ARCHITECTURE
D23), so a TLS-terminating proxy never reads it; `pclite sql` uses it.
`PCLITE_LOGIN_PLAINTEXT=off` leaves only the exchange:

```sh
curl --cacert ca.crt -d '{"user":"alice","passphrase":"..."}' https://localhost:8443/v1/login
curl --cacert ca.crt -H "Authorization: Bearer $TOKEN" https://localhost:8443/v1/session
curl --cacert ca.crt -H "Authorization: Bearer $TOKEN" -d '{"id":"u1","email":"ana@example.com"}' \
  https://localhost:8443/v1/tables/users/rows
curl --cacert ca.crt -H "Authorization: Bearer $TOKEN" -d '{"column":"email","value":"ana@example.com"}' \
  https://localhost:8443/v1/tables/users/find
```

Sealed start: once the seal is enabled (`pclite seal --enable`, or
`PCLITE_SEAL=on`) it is permanent: the server keyring is re-sealed under the
typed passphrase and never opens from a file again. The server waits until
someone opens it, and a restart or `seal` closes it again:

```sh
docker compose run --rm $V pclite unseal --socket /data/unseal.sock
docker compose run --rm $V pclite seal   --socket /data/unseal.sock
docker compose run --rm $V pclite seal   --socket /data/unseal.sock --enable   # for good
# from another host, through a proxy that cannot read the passphrase:
pclite unseal --server https://pclited.example:8443 --ca ca.crt
```

Read-only SQL console for users with the `sql` grant (only the tables they
can read; sealed columns open with their keys when the row key is selected):

```sh
docker compose run --rm $V pclite sql --server https://pclited:8443 --ca /data/tls/ca.crt \
  --user alice --query "SELECT id, email, nickname FROM users ORDER BY id"
```

More databases in one instance: list them in `PCLITE_DATABASES_FILE`
(name, path, file purpose, policy). Their routes are `/v1/db/<name>/...`,
grants name their tables `<name>.<table>`, and their key purposes carry the
name (`column:sales.orders.total`):

```sh
docker compose run --rm $V pclite keyring rotate --keyring /data/server.keyring --purpose file:sales
docker compose run --rm $V pclite keyring rotate --keyring /data/server.keyring --purpose column:sales.orders.total
docker compose run --rm $V pclite sql --server https://pclited:8443 --ca /data/tls/ca.crt \
  --user alice --database sales --query "SELECT id, total FROM orders"
```

The same console in the browser: `https://<server>:8443/console/`
(`PCLITE_WEB_CONSOLE=off` turns it off).

A user who keeps hitting tables, columns or the console beyond their
grants collects strikes (security events); at `PCLITE_STRIKE_LIMIT` their
sessions end and logins are refused until an administrator unblocks:

```sh
docker compose run --rm $V pclite user unblock --socket /data/unseal.sock --name alice
# for good, without rotating keys (recreate the user to give access again):
docker compose run --rm $V pclite user revoke --socket /data/unseal.sock --name alice
```

### Named queries

An administrator writes the SQL once; clients run it by name and send only
values, so they never write SQL. Queries live inside each database (table
`pcl_queries`), sealed and backed up with it.

**1. Grants.** `queries` makes a user an administrator of named queries
(create, change, delete, and run them all); `query:<name>` lets a user run
one (`query:<db>.<name>` in another database):

```sh
docker compose run --rm $V pclite user add --keyring /data/server.keyring --users /data/users \
  --name quinn --purpose column:users.email,column:users.salary --grant users:read,queries
docker compose run --rm $V pclite user add --keyring /data/server.keyring --users /data/users \
  --name rita --purpose column:users.email --grant query:by_email
```

**2. Create.** One read-only statement over the policy tables. Parameters
are written `:name`. To search an encrypted column, compare its blind-index
column with a parameter and declare it in `index` (`"<param>":
"<table>.<column>"`): the server turns the value into the blind index with
the caller's key.

```sh
TOKEN=$(curl -s --cacert ca.crt -d '{"user":"quinn","passphrase":"..."}' https://localhost:8443/v1/login | jq -r .token)
curl --cacert ca.crt -H "Authorization: Bearer $TOKEN" https://localhost:8443/v1/queries -d '{
  "name": "by_email",
  "description": "User by e-mail",
  "sql": "SELECT id, email, salary, nickname FROM users WHERE email_idx = :email",
  "index": {"email": "users.email"}
}'
```

**3. Run.** Send the values of every parameter, nothing more:

```sh
curl --cacert ca.crt -H "Authorization: Bearer $RITA" https://localhost:8443/v1/queries/by_email/run \
  -d '{"params": {"email": "ana@example.com"}, "limit": 100}'
# {"columns":["id","email","salary","nickname"],"rows":[["u1","ana@example.com",{"encrypted":true},"ana"]],"truncated":false}
```

Sealed columns open only with the caller's keys (rita has no salary key).

| Route | Who | Does |
|---|---|---|
| `GET /v1/queries` | any user | Lists the queries the user may run (SQL shown to administrators only) |
| `POST /v1/queries` | `queries` | Creates `{name, sql, description, index}` |
| `GET /v1/queries/{name}` | runner or `queries` | Shows one |
| `PUT /v1/queries/{name}` | `queries` | Changes `{sql, description, index}` |
| `DELETE /v1/queries/{name}` | `queries` | Deletes |
| `POST /v1/queries/{name}/run` | `query:<name>` or `queries` | Runs with `{params, limit}` |

The same routes exist as `/v1/db/{db}/queries/...` for the other databases.
In the web console, an administrator writes the SQL in the editor and uses
**Save as named query** (name, description, `param=table.column` for blind
indexes); every user sees the queries they may run and fills a field per
parameter. The SQL goes in the JSON body as it is: no encoding is needed.
Refused: anything but one read-only statement, tables outside the policy,
`?` parameters, values that do not match the parameters exactly.

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md): components, boundaries, flows and decisions
- [THREAT-MODEL.md](THREAT-MODEL.md): what is protected, against whom, and how to operate it
- [ROADMAP.md](ROADMAP.md): decided stages
- [PROPOSALS.md](PROPOSALS.md): ideas under discussion
- [NON-GOALS.md](NON-GOALS.md): what the project will not do
- [CHANGELOG.md](CHANGELOG.md): released changes
- [SECURITY.md](SECURITY.md): how to report vulnerabilities
- [CONTRIBUTING.md](CONTRIBUTING.md): how to contribute

## Development

Docker Compose is the only interface for build, tests and tools. All services
are in the `tools` profile.

| Command | What it does |
|---|---|
| `docker compose run --rm --build build` | Builds and vets every package |
| `docker compose run --rm --build test` | Runs the test suite with the race detector |
| `docker compose run --rm --build demo-setup`, `demo-check` | Trial instance and its end-to-end check (see "Try it") |
| `docker compose run --rm --build loadtest` | Load test: plain SQLite vs the encryption layers (`LOAD_SECONDS`, `LOAD_ROWS`, `LOAD_READERS`, `LOAD_ROUNDS`) |
| `docker compose run --rm --build webtest` | Checks the web console exchange code (Node) against the Go vector |
| `docker compose run --rm --build lint` | Runs golangci-lint (`golangci.yml`) |
| `docker compose run --rm --build vulncheck` | Runs govulncheck and osv-scanner |
| `docker compose run --rm --build bench` | Benchmarks the encrypting VFSs against SQLCipher (cgo, benchmark-only module) |
| `HOST_UID=$(id -u) HOST_GID=$(id -g) docker compose run --rm --build tidy` | Runs `go mod tidy` and writes `go.mod`/`go.sum` back |
| `HOST_UID=$(id -u) HOST_GID=$(id -g) docker compose run --rm --build fmt` | Formats the Go sources in place (`gofmt -w`) |
| `docker compose build pclite` | Builds the final image (command-line tool) |
| `docker compose build pclited` | Builds the API server image |
| `FUZZTIME=5m docker compose run --rm --build fuzz` | Runs every fuzz target (default 30s each) |

Use `--build`: the images copy the source code, so without it they test stale code.
Verbose spike results: `docker compose run --rm --build test go test -v ./internal/filespike`.

## License

[Mozilla Public License 2.0](LICENSE).

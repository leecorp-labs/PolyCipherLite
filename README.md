# PolyCipherLite

Layered encryption for SQLite in pure Go (no CGO): the database file, each
table and each column, with keys per user, integrity checks and rollback
detection.

> **Status:** `v0.2.0`, still in testing but stable for writing: it passed a
> large test battery, with a million rows re-encrypted under live traffic and
> the process killed and the files damaged mid-write, every value checked
> afterwards. Not reviewed by third parties yet. Keep backups (`pclite backup`)
> and test restoring them. See [CHANGELOG.md](CHANGELOG.md) and
> [ROADMAP.md](ROADMAP.md).

| You want to | Use | Guide |
|---|---|---|
| Store data encrypted behind an API, with users, grants and a web console | the server `pclited` and the tool `pclite` | [docs/USAGE.md](docs/USAGE.md) |
| Encrypt SQLite inside your own Go program | the library (`keyring`, `aeadvfs`, `codec`, `policy`) | [docs/SDK.md](docs/SDK.md) |

## Run the API server

Needs Docker with Compose. Each `pclite` command asks for passphrases: the
server's (24 characters or more) and the first user's (16 or more).

```sh
git clone https://github.com/leecorp-labs/PolyCipherLite.git && cd PolyCipherLite
docker compose build pclite pclited
V="-v polycipherlite_pclited-data:/data"

docker compose run --rm $V pclite keyring init   --keyring /data/server.keyring
docker compose run --rm $V pclite keyring rotate --keyring /data/server.keyring --purpose file:app
docker compose run --rm $V pclite keyring rotate --keyring /data/server.keyring --purpose server:pepper
docker compose run --rm $V pclite passfile --out /data/server.pass   # the server passphrase again, so it opens alone
docker compose run --rm $V pclite user add --keyring /data/server.keyring --users /data/users \
  --name ops-chief --grant admin,sql,queries,tables   # a name that is not obvious: it also guards the extraction

docker compose up -d pclited
```

The server listens on <https://localhost:8443>. The least you need to know
about its settings ([.env.example](.env.example) lists all). Every path
already has a default under `/data`, in the server itself, with or without
this Compose file: set one only to put that file somewhere else.

| Setting | Default | Meaning |
|---|---|---|
| `PCLITE_SERVER_KEYRING` | `/data/server.keyring` | the server keyring |
| `PCLITE_DB_PATH` | `/data/app.db` | the database |
| `PCLITE_TLS_CERT`, `PCLITE_TLS_KEY` | `/data/tls/server.crt`, `/data/tls/server.key` | the server's certificate and key |
| `PCLITE_TLS_HOSTS` | empty | names and addresses of a self-signed certificate, comma separated |
| `PCLITE_SERVER_PASSPHRASE_FILE` | none (Compose: `/data/server.pass`) | the passphrase file that opens the server alone; without it the server starts sealed and waits for the passphrase |
| `PCLITE_WEB_SETUP` | `off` | `on`: a new instance is set up once from the web console; `off`: only locally with `pclite` |
| `PCLITE_HOST_PORT` | `8443` | port on the host (Compose) |

It is always TLS 1.3. With a certificate and key in `/data/tls` it uses
them; without them it makes a self-signed certificate there on its first
start (900 days, for localhost, 127.0.0.1, ::1, the host name and the names
in `PCLITE_TLS_HOSTS`) and logs its fingerprint. To trust it:

```sh
docker compose cp pclited:/data/tls/server.crt server.crt
curl --cacert server.crt https://localhost:8443/readyz
```

For an instance published as a web management interface, skip the
`pclite` commands: start it with `PCLITE_WEB_SETUP=on` and set it up once at
<https://localhost:8443/console/setup.html> (unseal passphrase and first
administrator; the unseal passphrase is never stored, so each restart is
opened at `/console/unseal.html`).

Sign in at <https://localhost:8443/console/> as `ops-chief` to create
tables and users. Programs use an API key instead of a passphrase: create
one in the console's API keys tab and send `Authorization: Bearer <token>`. The seal, backups, the API and a throwaway trial instance:
[docs/USAGE.md](docs/USAGE.md).

## Use it as a library

```sh
go get github.com/leecorp-labs/PolyCipherLite
```

```go
ring := keyring.New()                         // one key per purpose
ring.Rotate("file:app")                       // the database file
ring.Rotate("column:users.email")             // one sealed column
sealed, _ := ring.SealWithPassphrase(pass)    // store it apart from the database

aeadvfs.Register("app", ring, "file:app")     // every page encrypted
db, _ := aeadvfs.Open("app.db", "app", nil)   // a *sql.DB

d, _ := policy.New(db, policy.Policy{Tables: []policy.Table{{Name: "users", RowKey: "id",
	Columns: []policy.Column{{Name: "email", Encrypted: true, Index: "email_idx"}, {Name: "nickname"}}}}}, ring)
d.CreateTables(ctx)
d.Insert(ctx, "users", policy.Row{"id": "1", "email": "ana@example.com", "nickname": "ana"})
rows, _ := d.FindBy(ctx, "users", "email", "ana@example.com") // search a sealed column
```

The complete program, with its errors handled, is
[examples/minimal](examples/minimal/main.go); one keyring per person, with
rotations and access taken away, is [examples/users](examples/users/main.go)
(both run by the tests). Rotation,
re-encryption, backups and per-user keys: [docs/SDK.md](docs/SDK.md).

## Documentation

- [docs/USAGE.md](docs/USAGE.md): server and command-line tool
- [docs/ADMIN.md](docs/ADMIN.md): administering a running instance (users, keys, settings, recovery)
- [docs/SDK.md](docs/SDK.md): the Go library
- [ARCHITECTURE.md](ARCHITECTURE.md): components, keys, flows and boundaries
- [docs/decisions/](docs/decisions/): one file per design decision, with its reasons and limits
- [docs/studies/](docs/studies/): measurements to reuse: SQLite writes and the WAL, PolyCipherLite under load and crashes
- [THREAT-MODEL.md](THREAT-MODEL.md): what is protected, against whom, and how to operate it
- [ROADMAP.md](ROADMAP.md): decided stages
- [PROPOSALS.md](PROPOSALS.md): ideas under discussion
- [NON-GOALS.md](NON-GOALS.md): what the project will not do
- [CHANGELOG.md](CHANGELOG.md): released changes
- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md): every command, test and tool
- [SECURITY.md](SECURITY.md): how to report vulnerabilities
- [CONTRIBUTING.md](CONTRIBUTING.md): how to contribute

## Development

Docker Compose is the only interface; always with `--build`, since the images
copy the source code.

```sh
docker compose run --rm --build test       # tests, with the race detector
docker compose run --rm --build lint       # golangci-lint
docker compose run --rm --build vulncheck  # govulncheck and osv-scanner
```

Every other command (trial instance, load and resilience tests, release
binaries, the GitHub workflow): [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## License

[Mozilla Public License 2.0](LICENSE).

# Using PolyCipherLite: server and command-line tool

How to run and operate the API server `pclited` and the command-line tool
`pclite`. To use the encryption in your own Go code instead, see
[SDK.md](SDK.md). Every setting is in [.env.example](../.env.example).

## The trial instance

A throwaway server with test certificates and two test users. It needs only
Docker with Compose and `git`, and runs in its own Compose project, so it
never touches a real instance.

```sh
git clone https://github.com/leecorp-labs/PolyCipherLite.git && cd PolyCipherLite
export COMPOSE_PROJECT_NAME=pclite-demo
export PCLITE_POLICY_FILE=/data/policy.json
read -rsp "Demo passphrase (24+ characters): " DEMO_PASSPHRASE && export DEMO_PASSPHRASE  # bash

docker compose run --rm --build demo-setup    # certificates, keyring, policy, users
docker compose up -d --build pclited          # https://localhost:8443 (PCLITE_HOST_PORT changes the port)
docker compose run --rm demo-check            # end-to-end check; ends with "all passed"
```

Then open <https://localhost:8443/console/> and sign in as `admin` (sees
everything) or `reader` (cannot open the salary), with the passphrase you typed. The
browser warns about the test certificate: accept it for this test only.
Remove everything with `docker compose down -v`.

After it:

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

**Try the seal:** the demo starts without it (`PCLITE_SEAL=off`: the
instance opens alone from `/data/server.pass`). Enabling it is for good on
that instance: the keyring is sealed again under a new passphrase, typed
twice (24 characters or more), and the instance closes at once.

```sh
V="-v pclite-demo_pclited-data:/data"
docker compose run --rm $V pclite seal --socket /data/unseal.sock --enable   # new sealed passphrase
docker compose restart pclited                                              # stays sealed, waits
docker compose run --rm $V pclite unseal --socket /data/unseal.sock         # opens with it
```

While sealed, every route answers `not_ready` and the console cannot sign
in; `pclite seal --socket ...` closes it again. Instead of `pclite unseal`,
the page <https://localhost:8443/console/unseal.html> opens it from a
browser (the sign-in page links to it while sealed): type the server
keyring passphrase; it travels sealed for a one-time key, never in plain.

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

## The API server `pclited`

`pclited` opens the instance (server keyring, databases, optional anchor
checks), serves TLS 1.3 (optional mTLS for a reverse proxy), logs users in
and serves the tables of `PCLITE_POLICY_FILE`. A user needs a grant on the
table (`read`, `write`, `delete`) and the key of each encrypted column they
touch.

### Set up an instance from the web

With `PCLITE_WEB_SETUP=on`, a new instance (empty volume) waits for its
setup at <https://localhost:8443/console/setup.html>: the unseal passphrase
(24 characters or more) and the first administrator, once
([D40](decisions/D40-web-setup-of-a-new-instance.md)). The unseal
passphrase is never stored: after every restart, open the instance at
`/console/unseal.html`. If it is lost, nothing can be recovered. Set the
instance up right after publishing it: until then, anyone who reaches the
page can. Without `PCLITE_WEB_SETUP`, create it with `pclite` as below;
pclited refuses to start on a new instance and says so.

### Set up an instance

New passphrases need at least 24 characters for the server keyring, its
passphrase file and the sealed passphrase, and 16 for users; at most 512.
Any character counts, spaces and accents included
([D34](decisions/D34-passphrase-length.md)).

Prepare the server volume with `pclite`. Put your own certificate in
`/data/tls` (`server.crt`, `server.key`, readable by user 65532), or let
pclited make a self-signed one there on its first start (900 days, names
from `PCLITE_TLS_HOSTS` besides localhost and the host name; its SHA-256
fingerprint goes to the log and the audit). It always serves TLS: there is
no way to start without a certificate. Existing files are never replaced.
Put the policy where `PCLITE_POLICY_FILE` points:

```sh
V="-v polycipherlite_pclited-data:/data"
docker compose run --rm $V pclite keyring init   --keyring /data/server.keyring
docker compose run --rm $V pclite keyring rotate --keyring /data/server.keyring --purpose file:app
docker compose run --rm $V pclite keyring rotate --keyring /data/server.keyring --purpose server:pepper
docker compose run --rm $V pclite keyring rotate --keyring /data/server.keyring --purpose column:users.email  # each encrypted column
docker compose run --rm $V pclite passfile --out /data/server.pass
docker compose run --rm $V pclite user add --keyring /data/server.keyring \
  --name alice --users /data/users --grant users:write,decrypt:users:email
docker compose up pclited
```

### Log in and use the tables

`POST /v1/login` takes the plain passphrase (below) or, safer, a one-time
exchange: `POST /v1/login/start` returns an X25519 key and `POST /v1/login`
takes the passphrase sealed for it and bound to the user (see
[D23](decisions/D23-login-exchange.md)), so a TLS-terminating proxy never reads it; `pclite sql` uses it.
`PCLITE_LOGIN_PLAINTEXT=off` leaves only the exchange:

```sh
curl --cacert ca.crt -d '{"user":"alice","passphrase":"..."}' https://localhost:8443/v1/login
curl --cacert ca.crt -H "Authorization: Bearer $TOKEN" https://localhost:8443/v1/session
curl --cacert ca.crt -H "Authorization: Bearer $TOKEN" -d '{"id":"u1","email":"ana@example.com"}' \
  https://localhost:8443/v1/tables/users/rows
curl --cacert ca.crt -H "Authorization: Bearer $TOKEN" -d '{"column":"email","value":"ana@example.com"}' \
  https://localhost:8443/v1/tables/users/find
```

### Sealed start

Once the seal is enabled (`pclite seal --enable`, or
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

### SQL console

The web console is at `https://<server>:8443/console/` (`PCLITE_WEB_CONSOLE=off`
turns it off): sign in, pick a database, browse the tables, run SQL and the
named queries you may use.

Read-only SQL console for users with the `sql` grant (only the tables they
can read; sealed columns open with their keys when the row key is selected):

```sh
docker compose run --rm $V pclite sql --server https://pclited:8443 --ca /data/tls/ca.crt \
  --user alice --query "SELECT id, email, nickname FROM users ORDER BY id"
```

### More databases in one instance

List them in `PCLITE_DATABASES_FILE`
(name, path, file purpose, policy). Their routes are `/v1/db/<name>/...`,
grants name their tables `<name>.<table>`, and their key purposes carry the
name (`column:sales.orders.total`):

```sh
docker compose run --rm $V pclite keyring rotate --keyring /data/server.keyring --purpose file:sales
docker compose run --rm $V pclite keyring rotate --keyring /data/server.keyring --purpose column:sales.orders.total
docker compose run --rm $V pclite sql --server https://pclited:8443 --ca /data/tls/ca.crt \
  --user alice --database sales --query "SELECT id, total FROM orders"
```

### Strikes, unblock and revoke

A user who keeps hitting tables, columns or the console beyond their
grants collects strikes (security events); at `PCLITE_STRIKE_LIMIT` their
sessions end and logins are refused until an administrator unblocks:

```sh
docker compose run --rm $V pclite user unblock --socket /data/unseal.sock --name alice
# for good, without rotating keys (recreate the user to give access again):
docker compose run --rm $V pclite user revoke --socket /data/unseal.sock --name alice
```

### Administration

A user with the grant `admin` (`pclite user add ... --grant ...,admin`)
administers the instance from the API or from the Tables and Users tabs of
the web console ([D35](decisions/D35-tables-created-at-run-time.md),
[D36](decisions/D36-user-administration-through-the-api.md),
[D37](decisions/D37-keys-the-server-manages.md)). Nobody handles keys: the
server creates them with each table and delivers them to the users allowed
to open each encrypted column.

**Create a table.** No passphrase; the grant `tables` is enough (`admin`
includes it). The creator gets the `delete` role and can open the new
encrypted columns at once:

```sh
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" https://localhost:8443/v1/tables -d '{
  "name": "patients", "row_key": "id",
  "columns": [{"name": "name", "encrypted": true, "index": "name_idx"}, {"name": "ward"}]
}'
```

**Create a user** with roles and the encrypted columns they may open
(`decrypt`: `"<table>"` for all of a table's, `"<table>:<column>"` for
one), first passphrase of 16 characters or more. Changing their grants
later needs no passphrase of theirs; their sessions end:

```sh
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" https://localhost:8443/v1/users -d '{
  "name": "nurse", "tables": {"patients": "write"}, "decrypt": ["patients:name"],
  "passphrase": {"passphrase": "..."}
}'
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" -X PUT https://localhost:8443/v1/users/nurse \
  -d '{"tables": {"patients": "write"}, "decrypt": ["patients"], "sql": true}'
```

**Rotate keys and re-encrypt**
([D38](decisions/D38-key-rotation-of-run-time-tables.md)). A rotation gives
a table new keys for what is written from then on; users keep working.
Existing values stay under the older keys until re-encrypted, a batch at a
time, each value verified before and after it is written:

```sh
T=https://localhost:8443/v1/tables/patients
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" -X POST $T/rotate
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" $T/reencrypt            # {"pending": 1200}
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" -X POST $T/reencrypt    # up to 20 s; repeat until "done": true
```

| Setting | Default | Meaning |
|---|---|---|
| `PCLITE_KEY_ROTATION` | `off` | age after which tables get new keys (1h to 8760h) |
| `PCLITE_REENCRYPT` | `manual` | `manual`: only the route above; `auto`: on schedule |
| `PCLITE_REENCRYPT_INTERVAL` | `1h` | time between cycles (1m to 24h) |
| `PCLITE_REENCRYPT_BUDGET` | `5m` | longest run per cycle |
| `PCLITE_REENCRYPT_BATCH` | `500` | rows per transaction |
| `PCLITE_REENCRYPT_WINDOW` | any time | `HH:MM-HH:MM`, time zone `TZ` (Compose default UTC) |

**Plain passphrase login.** `PCLITE_LOGIN_PLAINTEXT=on` (default) also
accepts the passphrase itself at `POST /v1/login`. With `off` the server
keeps running and refuses it (403 `login_plaintext_off`); the web console
and `pclite sql` use the one-time exchange and keep working, as do clients
that use it. Clients that send the passphrase in plain (scripts, the trial
check) must move to the exchange first. Creating a user with a plain first
passphrase is refused the same way.

Removing a user's `decrypt` rotates the tables concerned (`rotated` in the
reply); re-encrypt them too, so keys the user may have copied stop opening
the older values. The schedule runs inside pclited: no cron is needed.

The plain `"passphrase"` form works while `PCLITE_LOGIN_PLAINTEXT` is on;
otherwise send `{"sealed": {...}}` for a key from `POST /v1/admin/start`
(use `pclited/admin/1`, bound to `user:<name>`), as the console does.
`GET /v1/users`, `POST /v1/users/{name}/unblock` and `/revoke` complete the
set; `GET /v1/routes` lists every route.

### Writes and the WAL

How pclited keeps up with writes
([D41](decisions/D41-background-checkpoints-and-write-queue.md)): WAL
checkpoints run in the background instead of inside a write, and the
writes of each database wait their turn. An administrator changes the
values in the console's Settings tab, which also shows each database's
WAL, or through the API; they apply at once and are kept in the main
database, over the environment:

```sh
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" https://localhost:8443/v1/settings
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" -X PUT https://localhost:8443/v1/settings -d '{
  "writes": {"checkpoint_ms": 1000, "wal_soft_limit_mb": 64, "wal_hard_limit_mb": 1024, "write_queue": true}
}'
```

| Setting | Default | Meaning |
|---|---|---|
| `PCLITE_WAL_CHECKPOINT` | `1s` | time between background checkpoints (10ms to 1m) |
| `PCLITE_WAL_SOFT_LIMIT` | `64MB` | above it, the WAL is truncated when no reader holds it; `0` = off |
| `PCLITE_WAL_HARD_LIMIT` | `1GB` | above it, writes pause (up to 5 s) until the WAL is truncated; `0` = off |
| `PCLITE_WRITE_QUEUE` | `on` | writes of each database wait their turn instead of competing |

### Settings at run time and the emergency seal

The `PCLITE_KEY_ROTATION` and `PCLITE_REENCRYPT_*` settings of
[Administration](#administration), the session lifetime, the
[strikes](#strikes-unblock-and-revoke) and the plain login are changed the same way, in the
Settings tab or with `PUT /v1/settings`, one group at a time
([D42](decisions/D42-settings-at-run-time-and-emergency-seal.md)):

```sh
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" -X PUT https://localhost:8443/v1/settings -d '{
  "access": {"session_ttl_s": 1800, "strike_limit": 5, "strike_window_s": 900, "login_plaintext": false}
}'
```

| Group | Fields (bounds) |
|---|---|
| `rotation` | `key_rotation_hours` (0 or 1 to 8760), `reencrypt_auto`, `reencrypt_interval_s` (60 to 86400), `reencrypt_budget_s` (1 to 86400), `reencrypt_batch` (1 to 10000), `reencrypt_window` (`HH:MM-HH:MM` or empty) |
| `access` | `session_ttl_s` (1 to 28800), `strike_limit` (0 to 1000), `strike_window_s` (1 to 86400), `login_plaintext` |
| `writes` | see [Writes and the WAL](#writes-and-the-wal) |

**Emergency seal.** The Seal now button (or `POST /v1/seal`) ends every
session and closes the databases at once; the instance opens again only
with the unseal passphrase at `/console/unseal.html`. With a passphrase
file configured, restarting the server opens it again by itself.

### Databases from the console

An administrator creates a database in the database bar of the console or
with the API, with no passphrase; it opens again on every start
([D43](decisions/D43-databases-created-at-run-time.md)). Its file is
`<name>.db` next to the main database:

```sh
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" https://localhost:8443/v1/databases -d '{"name": "sales"}'
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" https://localhost:8443/v1/db/sales/tables -d '{...}'
```

### Links between tables

A column can hold the row key of another table of the same database
([D44](decisions/D44-links-between-tables.md)): a **link by id** (plain,
a SQL foreign key: direct joins, and a row others point to cannot be
deleted, 409 `linked`) or a **blind link** (encrypted, with an optional
blind index to find the rows that point to one). A value with no target is
refused (409 `link_target`):

```sh
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" https://localhost:8443/v1/tables -d '{
  "name": "visits", "row_key": "id",
  "columns": [{"name": "patient_id", "references": "patients"},
              {"name": "patient", "encrypted": true, "index": "patient_idx", "references": "patients"}]
}'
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
  --name quinn --grant users:read,decrypt:users,queries
docker compose run --rm $V pclite user add --keyring /data/server.keyring --users /data/users \
  --name rita --grant decrypt:users:email,query:by_email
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

### API keys for programs

A program calls the API with an API key instead of a passphrase
([D47](decisions/D47-api-keys.md)). Each user creates their own, in the
console's API keys tab or with the API, and the key has exactly that
user's grants. The token is shown once:

```sh
curl --cacert ca.crt -H "Authorization: Bearer $SESSION" https://localhost:8443/v1/api-keys \
  -d '{"name": "report job", "expires_days": 90}'          # {"key": {...}, "token": "pclk_..."}
curl --cacert ca.crt -H "Authorization: Bearer pclk_..." https://localhost:8443/v1/tables/patients/rows/p1
curl --cacert ca.crt -H "Authorization: Bearer $SESSION" -X DELETE https://localhost:8443/v1/api-keys/<id>
```

`GET /v1/api-keys` lists the caller's keys (administrators add `?user=` or
`?all=1`). A revoked or expired key, or one whose owner is blocked or
revoked, answers 401.

### Extract every value (recovery and analysis)

`pclited extract` writes every value of every database in clear, to a new or
empty folder ([D46](decisions/D46-extraction-for-recovery.md)). It needs
three values: the server keyring passphrase (the unseal passphrase of a web
setup) and the name and passphrase of an administrator, whose name may not
be `admin`. Stop the server first:

```sh
docker compose stop pclited
docker compose run --rm pclited extract --out /data/extract --insecure-plaintext
docker compose cp pclited:/data/extract ./extract   # then delete /data/extract
```

Each table goes to `<database>/<table>.jsonl`, one row per line; values that
would not open are named in `_unreadable`; `manifest.json` counts rows per
table. Every attempt is audited as insecure. For automation, send the three
values one per line with `--passphrase-fd 0` (`docker compose run --rm -T`).

## The command-line tool `pclite`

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
the anchor and the blind indexes; [D26](decisions/D26-key-retirement.md)).

`pclite restore --from /data/app.bak` restores in place (the server
stopped); over a damaged file, `--replace` checks the backup, sets the
damaged files aside (never deleted, never overwritten) and restores into a
new file. If a restore stops half way, run the same command again: until
then `pclite verify` and pclited refuse the database and say that a restore
was interrupted.

With the seal enabled (the server keyring of `pclited`), `backup` encrypts
the copy with the seal key and `restore` needs the sealed keyring;
plaintext export is then refused ([D25](decisions/D25-backup-modes-by-seal.md)).

Passphrases are read from the terminal without echo; for automation use
`--passphrase-fd 0` and send one passphrase per line on stdin
(`docker compose run --rm -T`). `pclite` without arguments lists every
command. Messages follow `PCLITE_LANG` (`pt-BR`, `en`).

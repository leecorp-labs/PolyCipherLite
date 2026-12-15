# Administering pclited

What an administrator does on a running instance: users and their grants,
tables and their keys, settings, the seal and recovery. Setting up and
using an instance is in [USAGE.md](USAGE.md).

## Strikes, unblock and revoke

A user who keeps hitting tables, columns or the console beyond their
grants collects strikes (security events); at `PCLITE_STRIKE_LIMIT` their
sessions end and logins are refused until an administrator unblocks:

```sh
docker compose run --rm $V pclite user unblock --socket /data/unseal.sock --name alice
# for good, without rotating keys (recreate the user to give access again):
docker compose run --rm $V pclite user revoke --socket /data/unseal.sock --name alice
```

## Users, tables and key rotation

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

## Writes and the WAL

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
| `PCLITE_WAL_SOFT_LIMIT` | `64MB` | WAL in use above it: it starts over, reusing its file, once readers let it; writes wait their turn meanwhile, seconds on a busy disk ([study](studies/sqlite-wal-writes.md)); `0` = off |
| `PCLITE_WAL_HARD_LIMIT` | `1GB` | WAL file above it: writes pause (up to 5 s) while it is cut to zero; `0` = off |
| `PCLITE_WRITE_QUEUE` | `on` | writes of each database wait their turn instead of competing |

## Settings at run time and the emergency seal

The `PCLITE_KEY_ROTATION` and `PCLITE_REENCRYPT_*` settings of
[Users, tables and key rotation](#users-tables-and-key-rotation), the session lifetime, the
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

## Databases from the console

An administrator creates a database in the database bar of the console or
with the API, with no passphrase; it opens again on every start
([D43](decisions/D43-databases-created-at-run-time.md)). Its file is
`<name>.db` next to the main database:

```sh
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" https://localhost:8443/v1/databases -d '{"name": "sales"}'
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" https://localhost:8443/v1/db/sales/tables -d '{...}'
```

Remove one created this way with its name typed again; its files are set
aside under `removed/` next to the main database, never deleted
([D48](decisions/D48-removing-a-database.md)):

```sh
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" -X DELETE https://localhost:8443/v1/databases/sales -d '{"confirm": "sales"}'
```

## Groups of grants (roles)

Define the grants of a group once and link users to it
([D45](decisions/D45-roles.md)): members, and their API keys, get them at
once; what they lose gets new keys. In the console: Users tab, Groups.

```sh
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" -X PUT https://localhost:8443/v1/roles/nurses -d '{
  "description": "ward nurses", "tables": {"sales.orders": "read", "patients": "write"},
  "decrypt": ["patients:name"], "sql": false, "queries": []
}'
curl --cacert ca.crt -H "Authorization: Bearer $ADMIN" -X PUT https://localhost:8443/v1/users/nina \
  -d '{"roles": ["nurses"], "tables": {}, "decrypt": []}'
```

## Links between tables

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

## Extract every value (recovery and analysis)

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

## Metrics and profiles

The console's Monitoring tab (administrators) shows what the instance
costs and how it is used, with no setting: CPU, memory, disk, sessions,
requests and errors, sign-ins and refusals, the most used routes with
their times, and each database's size and WAL. The same counters go to
Prometheus when you turn its listener on.

pclited serves metrics for Prometheus on a listener of its own, off by
default ([D49](decisions/D49-metrics-and-profiles.md)): counts and times
only, never values, keys, table or user names. Turn it on with
`PCLITE_METRICS_ADDR=:9443`; the Compose file maps it to
`127.0.0.1:9443` on the host (`PCLITE_METRICS_HOST_PORT`). It uses the
API's TLS certificate:

```yaml
# prometheus.yml
scrape_configs:
  - job_name: pclited
    scheme: https
    tls_config: { ca_file: /etc/prometheus/pclited.crt }   # the server's certificate (docker compose cp pclited:/data/tls/server.crt)
    static_configs: [{ targets: ["pclited:9443"] }]
```

| Metric | Meaning |
|---|---|
| `pclite_http_requests_total{route,method,code}`, `pclite_http_request_duration_seconds` | requests and latency by route pattern |
| `pclite_audit_events_total{event,outcome}` | audited events: `auth.login` with outcome `error` counts refused logins; `access.strike`, `auth.blocked`, `admin.*`, `data.*` |
| `pclite_reencrypt_values_total`, `pclite_reencrypt_unreadable_total` | re-encryption progress |
| `pclite_sealed`, `pclite_sessions` | the seal (1 = sealed) and live sessions |
| `pclite_wal_bytes{database}` and the other `pclite_wal_*` | how the WAL of each database keeps up |
| `go_*`, `pclite_uptime_seconds` | the Go runtime |

`PCLITE_PPROF=on` adds the Go profiles under `/debug/pprof/` on the same
listener, for example `go tool pprof https+insecure://localhost:9443/debug/pprof/heap`.
They show internals: turn them on only to investigate, then off again.

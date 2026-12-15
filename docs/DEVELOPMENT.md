# Development

Commands of the project, tests and tools. The quick start for users is in
the [README](../README.md).

Docker Compose is the only interface for build, tests and tools. All services
are in the `tools` profile.

| Command | What it does |
|---|---|
| `docker compose run --rm --build build` | Builds and vets every package |
| `docker compose run --rm --build test` | Runs the test suite with the race detector |
| `docker compose run --rm --build demo-setup`, `demo-check` | Trial instance and its end-to-end check (see [USAGE.md](USAGE.md#the-trial-instance)) |
| `docker compose run --rm --build rekeytest` | Large re-encryption test: traffic, kills and damage, every value checked (`REKEY_ROWS`, `REKEY_BATCH`, `REKEY_KILLS`) |
| `docker compose run --rm --build resiliencetest` | Resilience: re-encryption, restore and forced recovery killed at five points, every value checked |
| `scripts/server-resilience.sh` | Server resilience: a real pclited killed five times during re-encryption (host, Compose only) |
| `docker compose run --rm --build loadtest` | Load test: plain SQLite vs the encryption layers (`LOAD_SECONDS`, `LOAD_ROWS`, `LOAD_READERS`, `LOAD_ROUNDS`) |
| `docker compose run --rm --build webtest` | Checks the web console exchange code (Node) against the Go vector |
| `docker compose run --rm --build lint` | Runs golangci-lint (`golangci.yml`) |
| `docker compose run --rm --build vulncheck` | Runs govulncheck and osv-scanner |
| `docker compose run --rm --build bench` | Benchmarks the encrypting VFSs against SQLCipher (cgo, benchmark-only module) |
| `HOST_UID=$(id -u) HOST_GID=$(id -g) docker compose run --rm --build tidy` | Runs `go mod tidy` and writes `go.mod`/`go.sum` back |
| `HOST_UID=$(id -u) HOST_GID=$(id -g) docker compose run --rm --build fmt` | Formats the Go sources in place (`gofmt -w`) |
| `HOST_UID=$(id -u) HOST_GID=$(id -g) docker compose run --rm --build dist` | Writes `pclite` and `pclited` for Linux amd64 and arm64, with `SHA256SUMS`, to `./dist` |
| `docker compose run --rm --build rekeytest pcl-rekey writers` | Writers study ([docs/studies/sqlite-wal-writes.md](studies/sqlite-wal-writes.md)): every scenario, 30 s each; `-e "REKEY_SCENARIO=<name>"` repeats one |
| `docker compose run --rm rekeytest pcl-rekey filekey` | File key study: rekey time by size, traffic meanwhile, a kill half way (`REKEY_FILE_ROWS`) |
| `docker compose build pclite` | Builds the final image (command-line tool) |
| `docker compose build pclited` | Builds the API server image |
| `FUZZTIME=5m docker compose run --rm --build fuzz` | Runs every fuzz target (default 30s each) |

GitHub Actions (`.github/workflows/ci.yml`) runs only when a `v*` tag is
pushed: the same services (build, tests, lint, vulnerabilities and the web
console check), then it keeps the binaries and the two images
(`images.tar.gz`) as artifacts of the run. Pushes to `main` and pull
requests run nothing there: run the services above locally before pushing,
and the full set before each tag. Nothing is published.

Use `--build`: the images copy the source code, so without it they test stale code.
Verbose spike results: `docker compose run --rm --build test go test -v ./internal/filespike`.

API load profile, on a trial instance (README of the trial in
[USAGE.md](USAGE.md#the-trial-instance)):

```sh
docker compose run --rm --build -T resilienceclient setup 10000
docker compose run --rm -T -e LOAD_ROWS=10000 resilienceclient load 10            # seconds per operation
docker compose run --rm -T -e LOAD_ROWS=10000 resilienceclient load-reencrypt 10  # the same while re-encrypting
```

`LOAD_CLIENTS` sets the clients (default 8).

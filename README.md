# PolyCipherLite

Layered encryption for SQLite in pure Go (no CGO): the database file, each
table and each column, with keys per user, integrity checks and rollback
detection.

> **Status:** early development, no released version. Not reviewed by third
> parties: do not use it to protect real data yet. See [ROADMAP.md](ROADMAP.md).

## Two ways to use it

| You want to | Use | Read |
|---|---|---|
| Store data encrypted behind an API, with users, grants and a web console | the server `pclited` and the tool `pclite` | [docs/USAGE.md](docs/USAGE.md) |
| Encrypt SQLite inside your own Go program | the library (`keyring`, `aeadvfs`, `codec`, `policy`) | [docs/SDK.md](docs/SDK.md) |

## Try it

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

curl, administration, problems and pipelines: [docs/USAGE.md](docs/USAGE.md#the-trial-instance).

## Documentation

- [docs/USAGE.md](docs/USAGE.md): server and command-line tool
- [docs/SDK.md](docs/SDK.md): the Go library
- [ARCHITECTURE.md](ARCHITECTURE.md): components, keys, flows and boundaries
- [docs/decisions/](docs/decisions/): one file per design decision, with its reasons and limits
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
| `docker compose run --rm --build demo-setup`, `demo-check` | Trial instance and its end-to-end check (see [Try it](#try-it)) |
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
| `docker compose build pclite` | Builds the final image (command-line tool) |
| `docker compose build pclited` | Builds the API server image |
| `FUZZTIME=5m docker compose run --rm --build fuzz` | Runs every fuzz target (default 30s each) |

Use `--build`: the images copy the source code, so without it they test stale code.
Verbose spike results: `docker compose run --rm --build test go test -v ./internal/filespike`.

## License

[Mozilla Public License 2.0](LICENSE).

# syntax=docker/dockerfile:1

# Single multi-stage Dockerfile. Each target is exposed as a Compose service
# (see docker-compose.yml). The last stage, pclite, is the final image: the
# command-line tool alone on an empty base, with no shell.

ARG GO_VERSION=1.27.5
ARG NODE_VERSION=22.12.0
ARG UBI_MICRO=registry.access.redhat.com/ubi10/ubi-micro:10.3-1794483856

# --- dependencies ------------------------------------------------------------
FROM golang:${GO_VERSION}-bookworm AS deps
WORKDIR /src
ENV CGO_ENABLED=0 \
    GOFLAGS=-mod=readonly
COPY go.mod go.sum* ./
RUN go mod download

# --- source ------------------------------------------------------------------
FROM deps AS source
COPY . .

# --- build check -------------------------------------------------------------
FROM source AS build
RUN go build ./... && go vet ./... && cd server && go build ./... && go vet ./...

# --- tests -------------------------------------------------------------------
# The race detector needs cgo; the library itself stays CGO-free.
FROM source AS test
ENV CGO_ENABLED=1
CMD ["sh", "-c", "go test -race -count=1 ./... && cd server && go test -race -count=1 ./..."]

# --- benchmarks ----------------------------------------------------------------
# Compares the pure-Go encrypting VFSs with SQLCipher. The SQLCipher side is a
# separate, benchmark-only module that needs cgo; it is never shipped.
FROM source AS bench
ENV CGO_ENABLED=1
RUN cd bench/sqlcipher && go mod download
CMD ["sh", "-c", "go test -run '^$' -bench . -benchmem ./internal/filespike ./aeadvfs && cd bench/sqlcipher && go test -run '^$' -bench . -benchmem ."]

# --- tool binaries (independent of the source, so they stay cached) ---------
FROM golang:${GO_VERSION}-bookworm AS tools
ARG GOLANGCI_LINT_VERSION=v2.15.0
ARG GOVULNCHECK_VERSION=v1.10.0
ARG OSV_SCANNER_VERSION=v2.7.1
RUN go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@${GOLANGCI_LINT_VERSION} \
 && go install golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION} \
 && go install github.com/google/osv-scanner/v2/cmd/osv-scanner@${OSV_SCANNER_VERSION}

# --- lint --------------------------------------------------------------------
FROM source AS lint
COPY --from=tools /go/bin/golangci-lint /usr/local/bin/
CMD ["sh", "-c", "golangci-lint run --config golangci.yml ./... && cd server && golangci-lint run --config ../golangci.yml ./..."]

# --- vulnerability check -----------------------------------------------------
# govulncheck covers the library module; osv-scanner every go.mod, including
# the benchmark-only module.
FROM source AS vulncheck
COPY --from=tools /go/bin/govulncheck /go/bin/osv-scanner /usr/local/bin/
CMD ["sh", "-c", "govulncheck ./... && (cd server && govulncheck ./...) && osv-scanner scan source --recursive ."]

# --- command-line tool build ---------------------------------------------------
FROM source AS pclite-build
RUN go build -trimpath -ldflags="-s -w" -o /out/pclite ./cmd/pclite \
 && mkdir -p /out/data /out/etc \
 && echo 'pclite:x:65532:65532:pclite:/data:/sbin/nologin' > /out/etc/passwd \
 && echo 'pclite:x:65532:' > /out/etc/group

# --- UBI 10 base files (release identification only; the tool needs no CA
# bundle: it makes no network connections) ------------------------------------
FROM ${UBI_MICRO} AS ubi

# --- load test -------------------------------------------------------------------
# ARCHITECTURE D32: the same workloads on plain SQLite, the stock Adiantum VFS,
# aeadvfs and aeadvfs with sealed columns (bench/load). Never shipped.
FROM source AS loadtest
RUN go build -o /usr/local/bin/pcl-load ./bench/load
CMD ["pcl-load"]

# --- large re-encryption test ----------------------------------------------------
# ARCHITECTURE D38: rotates and re-encrypts a large table under traffic,
# kills and damage, checking every value (bench/rekey). Never shipped.
FROM source AS rekeytest
RUN go build -o /usr/local/bin/pcl-rekey ./bench/rekey
CMD ["pcl-rekey"]

# --- web console tests ---------------------------------------------------------
# The browser exchange code (WebCrypto X25519/HKDF/AES-GCM) against a vector
# sealed by the Go code. Node only runs the tests; nothing of it ships.
FROM node:${NODE_VERSION}-bookworm-slim AS webtest
WORKDIR /web
COPY --chown=node:node server/internal/web/static ./static
COPY --chown=node:node server/internal/web/testdata ./testdata
USER node
CMD ["node", "--test", "testdata/exchange.test.mjs"]

# --- server resilience client (scripts/server-resilience.sh) ------------------
FROM source AS serverkill-build
RUN go build -o /out/pcl-serverkill ./bench/serverkill

# --- trial instance -------------------------------------------------------------
# Prepares a throwaway pclited volume and checks the running server (README,
# "Try it"). It has a shell and openssl; it is never shipped.
FROM golang:${GO_VERSION}-bookworm AS demo
COPY --from=pclite-build /out/pclite /usr/local/bin/pclite
COPY --from=pclite-build --chown=65532:65532 /out/data /data
COPY examples/policy.json /demo/policy.json
COPY --chmod=755 scripts/demo-setup.sh scripts/demo-check.sh /usr/local/bin/
COPY --from=serverkill-build /out/pcl-serverkill /usr/local/bin/pcl-serverkill
USER 65532:65532
WORKDIR /data
CMD ["demo-setup.sh"]

# --- release binaries (docker compose run --rm --build dist) -------------------
# pclite and pclited for Linux amd64 and arm64, pure Go, with their SHA-256,
# copied to ./dist (bind mount on purpose: the files leave the container).
FROM source AS dist
RUN set -e; for arch in amd64 arm64; do \
      GOARCH=$arch go build -trimpath -ldflags="-s -w" -o /out/pclite-linux-$arch ./cmd/pclite; \
      (cd server && GOARCH=$arch go build -trimpath -ldflags="-s -w" -o /out/pclited-linux-$arch ./cmd/pclited); \
    done; cd /out && sha256sum pclite* > SHA256SUMS
CMD ["sh", "-c", "cp /out/* /dist/"]

# --- API server build ----------------------------------------------------------
FROM source AS pclited-build
RUN cd server && go build -trimpath -ldflags="-s -w" -o /out/pclited ./cmd/pclited \
 && mkdir -p /out/data /out/etc \
 && echo 'pclited:x:65532:65532:pclited:/data:/sbin/nologin' > /out/etc/passwd \
 && echo 'pclited:x:65532:' > /out/etc/group

# --- API server image ----------------------------------------------------------
# Same empty base as pclite: no shell; only /pclited.
FROM scratch AS pclited
COPY --from=ubi /usr/lib/os-release /etc/os-release
COPY --from=ubi /etc/redhat-release /etc/redhat-release
COPY --from=ubi /etc/pki/product-default /etc/pki/product-default
COPY --from=pclited-build /out/etc/passwd /out/etc/group /etc/
COPY --from=pclited-build --chown=65532:65532 /out/data /data
COPY --from=pclited-build /out/pclited /pclited
USER 65532:65532
WORKDIR /data
EXPOSE 8443
ENTRYPOINT ["/pclited"]

# --- final image -------------------------------------------------------------
# Empty base: no shell, no package manager, nothing to exec but /pclite.
FROM scratch AS pclite
COPY --from=ubi /usr/lib/os-release /etc/os-release
COPY --from=ubi /etc/redhat-release /etc/redhat-release
COPY --from=ubi /etc/pki/product-default /etc/pki/product-default
COPY --from=pclite-build /out/etc/passwd /out/etc/group /etc/
COPY --from=pclite-build --chown=65532:65532 /out/data /data
COPY --from=pclite-build /out/pclite /pclite
USER 65532:65532
WORKDIR /data
ENV LANG=pt_BR.UTF-8
ENTRYPOINT ["/pclite"]

# D15. API server skeleton `pclited`

- **Stage:** 9a ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- Separate Go module `server/` (`replace` to the library at `../`), binary
  `pclited`, own image (`scratch` + UBI 10 release files, user 65532, no
  shell, 10 MB) and Compose service with the `pclited-data` volume.
- Configuration from environment values, paths and settings only
  (`PCLITE_SERVER_ADDR`, `PCLITE_TLS_CERT`, `PCLITE_TLS_KEY`,
  `PCLITE_TLS_CLIENT_CA`, `PCLITE_AUDIT_FILE`, `PCLITE_LANG`).
- TLS 1.3 only; with `PCLITE_TLS_CLIENT_CA`, mutual TLS: only clients with a
  certificate from that CA (the reverse proxy) connect. The proxy re-encrypts
  to the server and verifies its certificate. There is no plain HTTP mode.
- Added 2026-12-12: without a certificate and key (default
  `/data/tls/server.crt`, `server.key`), pclited makes a self-signed pair
  there (ECDSA P-256, 900 days, `PCLITE_TLS_HOSTS` names), logs and audits
  its fingerprint (`tls.self_signed`), and starts. Half a pair is refused.
  There is no switch to start without a certificate: pclited is always TLS.
- HTTP: stdlib `ServeMux`; `/healthz` (process alive) and `/readyz` (503
  until the instance is open, stage 9b). Every response is JSON in the
  client's language (`Accept-Language`, texts in `server/locales/`), with
  protective headers (CSP `default-src 'none'`, no-store, nosniff, frame
  deny, HSTS) and a 1 MiB body limit; other methods get a JSON 405. Server
  timeouts on headers, reads, writes and idle connections.
- `internal/harden` at start (no core dumps, non-dumpable); audit log as JSON
  lines (`server.start`, `server.stop`).

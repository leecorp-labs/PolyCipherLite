# D49. Metrics and profiles

- **Stage:** 31 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

pclited shows how it runs to a Prometheus server, and optionally the Go
profiles, without showing what it holds.

- **Off by default.** `PCLITE_METRICS_ADDR` (for example `:9443`) turns on
  a listener of its own, apart from the API port, with the API's TLS
  certificate (and client CA, when set). `/metrics` is never served on the
  API port. `PCLITE_PPROF=on` adds the Go profiles under `/debug/pprof/` on
  that listener only (it needs the address). The Compose file maps it to
  the host loopback only (`127.0.0.1:${PCLITE_METRICS_HOST_PORT}`).
- **Counts and times only.** Labels are route patterns
  (`/v1/tables/{table}/rows/{key}`, taken from the router, never the
  path), methods, status codes, audit event names, outcomes and database
  names. Never a value, a key, a row key, a table or user name.
- **What is shown.**
  - `pclite_http_requests_total{route,method,code}` and the histogram
    `pclite_http_request_duration_seconds{route,method}`;
  - `pclite_audit_events_total{event,outcome}`: every audited event
    (logins and refused logins, strikes, blocks, administration, data
    access, re-encryption), counted from the audit log;
  - `pclite_reencrypt_values_total`, `pclite_reencrypt_unreadable_total`;
  - `pclite_sealed` (1 while sealed), `pclite_sessions` (API keys
    included);
  - per database: `pclite_wal_bytes`, `pclite_wal_lag_frames`,
    `pclite_wal_checkpoints_total`, `pclite_wal_truncates_total`,
    `pclite_wal_forced_total` (D41);
  - `go_goroutines`, `go_memstats_heap_alloc_bytes`, `go_memstats_sys_bytes`,
    `go_gc_cycles_total`, `pclite_uptime_seconds`.
- **In the console too.** The counters always run in memory, listener or
  not. Administrators see them in the Monitoring tab (`GET /v1/status`):
  CPU (from the process CPU time between two readings), resident memory,
  Go heap, open files, the databases' size on disk and the free space of
  their folder, sessions, requests per second, 4xx and 5xx, sign-ins and
  refusals, strikes, blocks, re-encryption, the most used routes with their
  mean and 95th-percentile time, and each database's file and WAL. Read
  every 5 seconds while the tab is open. The Prometheus text also has
  `process_cpu_seconds_total`, `process_resident_memory_bytes` and
  `process_open_fds`.
- **No third-party library.** The Prometheus text format is written by the
  server itself (`server/internal/metrics`).

Risk: the Go profiles show internals (stack traces, memory layout) and
cost CPU while taken. Keep them off, and the metrics port reachable only
by the monitoring host.

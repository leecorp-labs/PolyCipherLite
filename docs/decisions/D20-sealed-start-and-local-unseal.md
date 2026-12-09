# D20. Sealed start and local unseal

- **Stage:** 10a ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- `PCLITE_SEAL=on`: `pclited` starts sealed. TLS and `/healthz` answer;
  every route that needs the instance answers `not_ready` (503), and
  `/readyz` 503. `off` (default) opens from the passphrase file as in D16.
- `internal/gate` holds the open state (`state.Runtime`: logins, database
  pools, policy). `Unseal` opens the instance with the passphrase given at
  run time; `Seal` ends every session, closes the database and wipes keys,
  pepper and grants key. The open state exists only in memory: a restart is
  sealed again. The API reads the current state per request.
- Local channel: a Unix socket in the server's volume (`PCLITE_UNSEAL_SOCKET`,
  mode 0600) that also checks the peer's user id (SO_PEERCRED) against the
  server's; one JSON line per connection (`unseal`, `seal`, `status`).
  `pclite unseal --socket` / `pclite seal --socket` use it.
- After each failure the gate refuses new attempts for 1 s, then 2 s, 4 s...
  up to 5 minutes; success resets. Every attempt and every seal is audited
  (`seal.unseal`, `seal.seal`, `seal.socket`).

# D19. Read-only SQL console

- **Stage:** 9e ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- Decided (2026-11-30), an exception to "never generic SQL" limited to
  reading: `POST /v1/sql` (`query`, `limit` up to 1000) for sessions with the
  `sql` grant (`pclite user add --grant ...,sql`), and `pclite sql`, a client
  that logs in, queries, prints a table and logs out.
- Runs on a second pool of the same database opened with `query_only`. An
  SQLite authorizer allows only SELECT, CTEs, reading the policy tables the
  session has `read` on, and a list of plain functions; writes, PRAGMA,
  ATTACH, schema tables and other functions are denied (`sql_denied`). SQLite
  reports a denied function as a plain error, so the authorizer records any
  denial itself. One statement per request (`sql_multiple`), 8 KiB, 5 s.
- Sealed columns are decrypted after SQL, outside SQLite, with the session
  keyring (`policy.DB.Open`), only when the result also has the row key of
  their table (column origin metadata); otherwise, or without the key, the
  cell is `{"encrypted": true}`. Plaintext never enters the SQL engine.
- The query text is audited (clipped to 2000 bytes), never the results.

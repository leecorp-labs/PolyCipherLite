# D48. Removing a database created at run time

- **Stage:** 29 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

An administrator takes a database created at run time (D43) out of the
instance: the remove button of the database bar, or
`DELETE /v1/databases/{name}` with `{"confirm": "<name>"}`.

- **Nothing is deleted.** The database closes and its files (database, WAL,
  shared memory) move to `removed/<name>-<UTC time>/` next to the main
  database; the answer says where. Its file key stays in `pcl_keys`, so the
  copy can still be opened by declaring it in `PCLITE_DATABASES_FILE`
  (same path and purpose `file:<name>`) after moving it back.
- **Only run-time databases.** The main database and those of the databases
  file answer 409 `not_removable`.
- **Confirmed.** The name must be typed again (400 `confirm_mismatch`).
- **The name is not reused**: its file key still exists.
- Grants and roles that named its tables stay as they were and give nothing
  until such a table exists again. Audited (`admin.database_remove`).

The console also marks the main database as the manager of the instance
(keys, users, groups and settings) and suggests a database per
application, so the writes of one do not queue behind another's (D41).

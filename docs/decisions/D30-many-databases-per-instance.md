# D30. Many databases per instance

- **Stage:** 17 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- The main database keeps its settings (`PCLITE_DB_*`) and gets a name,
  `PCLITE_DB_NAME` (default `main`). `PCLITE_DATABASES_FILE` lists the
  others as JSON: name, path, file purpose, and optional policy, anchor and
  continuous anchor. Names, paths and purposes must be unique (two files
  under one purpose could have pages swapped); a bad list stops the opening.
- Every database has its own VFS registration, read-write and `query_only`
  pools, anchors and tables. The policy of each database other than the
  main one gets the namespace of its name (`policy.Policy.Namespace`): its
  keys are `column:<db>.<table>.<column>` and `table:<db>.<table>`, and the
  namespace is bound into the associated data, so equal table names never
  share keys and a value copied across databases does not open. A policy
  file with another namespace is refused. The main database keeps plain
  names, so existing data and user keyrings stay valid.
- API: every table route and the console also exist as
  `/v1/db/{db}/tables/...` and `/v1/db/{db}/sql`; the routes without
  `/db/{db}` serve the main database. An unknown name answers
  `404 unknown_database`. `/v1/session` lists the databases where the user
  has a role (`databases`).
- Grants name the tables of the main database alone and the others as
  `<db>.<table>` (`pclite user add --grant sales.orders:write`); the `sql`
  grant opens the console in every database, limited to the tables with
  read there. Audit records and strikes carry `<db>.<table>`.
- Clients: `pclite sql --database NAME`; the web console has a database
  selector.
- Not covered: joins across databases (one query runs in one database;
  `ATTACH` is [D31](D31-attached-database-files.md)).

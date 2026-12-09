# D33. Named queries

- **Stage:** 20 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- Storage: the table `pcl_queries` inside each database (name, SQL,
  parameters as JSON, description, who created and changed it, when). It is
  sealed, anchored and backed up with the data, and every database has its
  own. Policy table names cannot start with `pcl_` (reserved). The console
  cannot read it (not a policy table).
- Grants: `query_admin` (`--grant queries`) creates, changes, deletes and
  runs every query; `queries` lists the names a user may run (`<name>`,
  `<db>.<name>`), independent of the `sql` console grant. Refusals are
  strikes, as for tables.
- Creation (`POST /v1/[db/{db}/]queries`, `PUT .../queries/{name}`): the
  server prepares the SQL under the console authorizer with every policy
  table of that database allowed: one statement, read-only, listed
  functions only, parameters written `:name` (positional `?` refused). The
  parameters come from the statement itself; `index` maps a parameter to an
  indexed encrypted column, checked against the policy.
- Running (`POST .../queries/{name}/run`, `{params, limit}`): the values must
  match the parameters exactly; they are bound, never concatenated. An index
  parameter is replaced by its blind index, computed with the caller's key
  (`policy.DB.BlindIndex`; no key answers `no_key`). The query may read every
  policy table of its database (the administrator decides what it returns:
  definer's choice of rows and columns), but sealed values still open only
  with the caller's keys, so a query never grants a key.
- Audit: `query.create|update|delete` with the SQL (clipped), `query.run`
  with the query name only, never the values.
- Web console: lists the queries the user may run with a field per
  parameter; for administrators, saves the editor's SQL as a named query and
  deletes. `pclite` has no query command yet (curl or the console).

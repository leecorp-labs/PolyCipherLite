# D43. Databases created at run time

- **Stage:** 28 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

Before, the other databases of an instance came only from
`PCLITE_DATABASES_FILE` (D30), read at start, with their file keys in the
server keyring file. Now an administrator also creates them from the web
console (the database bar) or `POST /v1/databases`, with no passphrase.

- **Key.** The server makes the file key (purpose `file:<name>`) and keeps
  it sealed with the server keyring in `pcl_keys` of the main database, as
  table keys are (D37). It never leaves the server and no route shows it.
- **File.** `<name>.db` next to the main database. An existing file is never
  overwritten (409 `database_exists`); the name follows the databases file
  rule (`[a-z][a-z0-9_]`, up to 31 characters) and must be new.
- **Lasting.** The database is listed in `pcl_databases` of the main
  database and opens again on every start, after those of the databases
  file; a name in both is refused at start. Tables, named queries and keys
  of the new database live in it, under its namespace (D30).
- `GET /v1/databases` lists every database with its table count. Both
  routes are audited (`admin.databases.list`, `admin.database`), refusals
  too. Administrators and users with the grant `tables` see every database
  in their session, so a new one can get its first table.
- Backups: the new file is backed up like any other database; its key is
  inside the main database, so restoring it needs the main database of the
  same time.
- Not done: removing a database (its file and key stay until removed by
  hand, offline).

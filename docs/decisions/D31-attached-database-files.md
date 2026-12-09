# D31. Attached database files

- **Stage:** 18 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- The file layer sees pages, not tables: every table of one file shares the
  file key. A table that needs its own file key therefore lives in its own
  database file, registered with its own purpose (`aeadvfs.Register(name,
  r, "file:sal")`).
- `ATTACH` attaches that **file** to a connection as a second schema; its
  tables become reachable as `sal.<table>` as a consequence, so one query
  can join both files. Nothing is merged: on disk there are still two files,
  each sealed with its own key. What is consolidated is the keyring: one
  keyring may hold both purposes; a keyring without a file's purpose cannot
  open or attach that file.
- `aeadvfs.Attach(conn, schema, path, vfs)` runs `ATTACH` with the file URI
  bound as a parameter and gives a new file the reserved bytes, like Setup
  does for the main file. ATTACH holds per connection, so it belongs in the
  init function of `aeadvfs.Open` (every connection of the pool gets it).
  Schema names follow `[a-z][a-z0-9_]`; `main` and `temp` are refused.
- Each file is a full database of its own: anchors, backup, restore,
  export and rekey run on it by opening it directly with its VFS (also with
  `pclite --db sal.db --purpose file:sal`).
- `policy` names tables without a schema; sealed columns of an attached
  file are read through a `policy.DB` on that file's own connection. In a
  join they come back sealed. `pclited` serves several databases through
  [D30](D30-many-databases-per-instance.md), not through ATTACH.

# D7. File layer: `aeadvfs`

- **Stage:** 3 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- Two layers from one keyring purpose. Page images of the main database, WAL
  and rollback journal are sealed with XChaCha20-Poly1305 in the 44 bytes
  SQLite reserves per page (`ciphertext | tag 16 | nonce 24 | key id 4`).
  Below, the stock Adiantum VFS of ncruces encrypts whole files, headers
  included, and handles partial-block writes and their locking.
- Associated data: format tag, file kind, offset and key id, so pages cannot
  be moved, swapped between kinds of file or relabeled.
- Page size fixed at 4096. `Setup`/`Open` set the reserved bytes on a new
  database (one VACUUM); writing page 1 without them is refused, so SQLite
  can never store data where the tag goes.
- Reads: an altered page in the database, or a WAL/journal page read
  normally, fails with `IOERR_DATA`. A whole WAL frame read (recovery or
  checksum rewrite) that fails authentication or is cut returns random bytes
  instead: SQLite's frame checksum rejects it and recovery stops there, so a
  torn tail after a crash does not prevent opening, and no chosen content can
  be injected.
- SQLite splits the write of a WAL padding frame at the sync point
  (`synchronous=FULL`); the first part is held until the page is complete.
- Rotation: pages are sealed with the active key and opened with the key id
  they carry; `VACUUM` re-seals every page. The Adiantum layer uses key id 1.
- Rejected: larger physical pages (offset translation, read-modify-write in
  the WAL and journal, torn blocks failing authentication) and a hash chain
  between pages (see [D28](D28-continuous-anchor.md)).
- Limits: a page replaced by an older valid version of itself is accepted
  by the VFS (the anchor, [D8](D08-integrity-anchor.md), detects it); temporary files get only the Adiantum layer, with random keys; use
  one purpose per database file; WAL/journal frame metadata is protected by
  the Adiantum layer only.

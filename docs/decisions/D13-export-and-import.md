# D13. Export and import

- **Stage:** 7a ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- `Export` copies the database to a new file through another VFS
  registration (another keyring purpose: a re-key, "changing tracks") and
  returns the copy's anchor. A plaintext target (plain SQLite) needs
  `AllowPlaintext`; otherwise it is refused before anything is written. The
  target must not exist.
- `Import` replaces the database with a file read through another
  registration, or a plain SQLite file. A plain file has no reserved bytes,
  so a temporary copy next to it is rewritten (page size 4096, 44 reserved
  bytes, VACUUM) and removed; the source is never modified. It re-anchors.
- Operations with an unencrypted file set `Event.Insecure`, to be logged as
  security events ([D25](D25-backup-modes-by-seal.md)). Values sealed by `codec` stay sealed:
  only the file layer changes.

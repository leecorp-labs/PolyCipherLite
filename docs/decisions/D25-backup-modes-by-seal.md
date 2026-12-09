# D25. Backup modes by seal

- **Stage:** 12 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- `pclite backup` picks the mode from the keyring. With the seal enabled
  (the keyring carries `server:sealed`) the copy is re-encrypted with the
  seal key (an export to that purpose), so making and restoring it needs
  the sealed keyring, opened with the sealed passphrase. The file
  `<backup>.sealed` marks the mode; `<backup>.anchor` is written as always.
  Audited as `backup.sealed`.
- Without the seal the backup keeps the database key (`aeadvfs.Backup`, [D9](D09-backup-and-restore.md)).
- `pclite restore` follows the marker: a seal-key backup is checked against
  its anchor under the seal key, then imported (re-encrypted with the
  database key) and re-anchored (`restore.sealed`); a keyring without the
  seal refuses it.
- Plaintext stays `export --insecure-plaintext` only: two warnings ("no
  seal", then "no key") and an insecure audit record; refused outright when
  the seal is enabled.

# D38. Key rotation and re-encryption

- **Stage:** 24 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

Two separate steps. **Rotation** creates a new key: its cost does not depend
on the size of the table. **Re-encryption** seals existing values again
with the newest key: its cost does, so it runs in small batches, and only
when asked or configured. Every sealed value carries the id of its key, so
values under several keys live side by side.

## Rotation

- Each encrypted column (or the table key) gets a new key, stored in
  `pcl_keys` ([D37](D37-keys-the-server-manages.md)) and merged into the
  server keyring (`keyring.Merge`); then every user who may decrypt the
  table gets it, live sessions first, envelopes next, with no new login.
  Values written from then on use it.
- It runs when an administrator asks (`POST /v1/[db/{db}/]tables/{table}/rotate`),
  when a user's `decrypt` grant is revoked, and when the newest key of a
  table is older than `PCLITE_KEY_ROTATION` (off by default).
- **Nothing is re-encrypted before the new keys reach the users**; a failed
  delivery is tried again, and pclited delivers every stored key when it
  opens, in case it stopped right after a rotation. A rotation and its
  delivery happen between two re-encryption batches, and the delivery gives
  every live session of every user the new keys in one pass, with no disk
  write in between: no session writes with the new key while another one
  still lacks it (a reader would take such a value for tampering).
- Changes of grants, envelopes and keys exclude each other and logins, so
  a delivery never brings back a grant just revoked.

## Re-encryption

- `policy.ReencryptBatch` (library) handles up to N rows: it opens each old
  value, seals it with the active key, **opens the result and compares it
  with the original**, writes it only over the value it came from, **reads
  it back**, and commits. Any difference rolls the batch back
  (`ErrVerify`). Values are prepared before the write transaction, so
  writers wait only for the updates.
- A value that does not open is counted (`unreadable`, a security event)
  and left as it was, never overwritten.
- `PCLITE_REENCRYPT=manual` (default): only
  `POST /v1/[db/{db}/]tables/{table}/reencrypt`, up to 20 seconds per call,
  called until `done`; `GET` counts the values pending.
- `PCLITE_REENCRYPT=auto`: a cycle inside pclited every
  `PCLITE_REENCRYPT_INTERVAL`, for at most `PCLITE_REENCRYPT_BUDGET`, inside
  the optional time of day `PCLITE_REENCRYPT_WINDOW`, going on from where
  the last one stopped. A finished table is left alone until its next
  rotation or a restart.
- The **library runs nothing by itself**: an embedding application calls
  `ReencryptBatch`, `PendingValues` and `CheckTable` when it wants.

## Why inside pclited

Not a cron beside it: that needs an administrator session and a shell,
which the image does not have, while the open instance holds the keys. Not
a trigger on requests: a random client would pay for it.

## Limits

- Old keys stay: older backups and values not yet re-encrypted need them.
  A user who copied an old key keeps reading those values until they are
  re-encrypted. Key id 1 of a column with a blind index keeps deriving the
  index ([D26](D26-key-retirement.md)).
- Tables of the policy file rotate offline (`pclite keyring rotate`); the
  server answers `keys_in_file`. Re-encryption covers them too.
- The file key still rotates with `VACUUM` only (`aeadvfs.Rekey`).
- The automatic mode reads each table once after a start, to learn whether
  old values are left.

## Measured

`bench/rekey` (Compose service `rekeytest`), 2026-12-11, one million rows
with two sealed values each (413 MB), 4 readers and 2 writers without
pause, on a shared host:

| | Duration | Write p99 | Longest write | Errors | Heap |
|---|---|---|---|---|---|
| no re-encryption | | 3.9 ms | 3.0 s | 0 | |
| batches of 500 | 1m49s | 22 ms | 5.9 s | 0 | 115 MB |
| one transaction for the table | 39 s | 5.0 ms | 7.2 s | 12 | 910 MB |

A new key took 14 ms, and opening with every value under an old key 1 ms.
Every value was checked after each condition: traffic, a backup in the
middle, ten kills (40,933 confirmed writes, none lost), damaged values
(found, left alone) and damaged pages (stopped with an error).

## Resilience

`docker compose run --rm --build resiliencetest`, 2026-12-11: five rounds,
each killing (SIGKILL) a re-encryption with clients writing, a restore from
backup (`pclite restore`) and a forced recovery over a damaged file
(`pclite restore --replace`), at 50%, 50%, 90%, 10% and 50% of the work; the
last round also leaves half a WAL frame of garbage, as a power cut in the
middle of a write would. One million rows (and again 300,000 with every
break landing inside the work). After every break every value opened and
held what it must, no confirmed write was lost, and the backup came back
whole.

- A broken re-encryption simply goes on: values already done stay under the
  new key, the others under the old one.
- A broken restore leaves the database as it was, or restored. Broken after
  the copy and before the new anchor is written, the anchor file is stale:
  `pclite verify` and a pclited checking the anchor still refuse the
  database, but say that a restore was interrupted (the marker
  `<anchor>.restoring`, written before the restore changes anything and
  removed with the new anchor), until the restore runs again. The marker
  only changes the message, never the refusal: anyone able to write the
  directory could plant it.
- A broken forced recovery leaves an incomplete database; running it again
  restores the backup. The damaged file set aside first is never
  overwritten (it was, by a recovery run twice within one second; fixed).

The real server too: `scripts/server-resilience.sh` (host, Docker Compose
only) kills a pclited container (SIGKILL) five times in the middle of an
automatic re-encryption, at the same points, with clients writing and
reading; after each restart every row is read back through the API, by the
administrator and by a reader whose keys come from an envelope.


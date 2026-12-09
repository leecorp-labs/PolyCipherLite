# D8. Integrity anchor

- **Stage:** 3.1 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- `ComputeAnchor` checkpoints the WAL, takes the write lock and, through an
  internal `PRAGMA pcl_anchor` served by the VFS, reads every page, checks it
  and computes HMAC-SHA-512 (key derived from key id 1) over each page's key
  id and tag, then the page count. Each page write gets a new random nonce, so
  its tag changes: any older version of any page changes the anchor.
- If other connections commit while it runs, it retries, then returns
  `ErrAnchorBusy`. `VerifyAnchor` compares in constant time and returns
  `ErrAnchorMismatch`.
- The anchor lives outside the database (e.g. next to the sealed keyring).
  The database and the anchor store are two separate durable stores, so they
  are updated in two phases, one write batch at a time (SQLite already
  serializes writers):
  1. on open, `VerifyAnchor` with the stored anchor;
  2. before a write batch, record "in transition" in the anchor store;
  3. commit the batch, `ComputeAnchor`, store it, clear "in transition".

  After a crash, SQLite recovery leaves the database either before or after
  the batch in transition. On open with "in transition" set: if the stored
  anchor matches, the batch was lost; otherwise the batch landed and the
  anchor is recomputed. Only that batch is unverifiable; every earlier state
  stays protected. Zero-window variant: D28.
- Cost: one full read of the file per call (about 1 s per GiB).

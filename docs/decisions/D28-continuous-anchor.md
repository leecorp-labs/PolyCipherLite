# D28. Continuous anchor

- **Stage:** 15 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- `aeadvfs.StartContinuous(db, store, want...)` keeps an anchor for every
  commit. The anchor is the page count and the sum modulo 2^256 of
  HMAC-SHA-256(k, page number || page content) over all pages (k derived
  from key 1 of the file purpose, label `aeadvfs/continuous-anchor`). It
  covers the plaintext, so checkpoints and rekeying do not change it, and a
  commit updates it with the pages it changed only. A sum of keyed PRF
  terms over distinct page numbers cannot be forged without k.
- The VFS follows the WAL: frame headers (page number, commit size) and
  page images of the open transaction are collected by offset (pages
  rewritten in place included); when the commit frame is written, the new
  anchor is computed and `store(prev, next)` runs before the frame reaches
  the disk; an error fails the commit. When the WAL sync returns,
  `store(next, next)` confirms it. Only a crash between those calls leaves
  the previous state acceptable. A commit that fails after its anchor was
  stored stops the chain (`ErrContinuousBroken`) until it is started again.
- Requirements: WAL with synchronous FULL or EXTRA (`ErrNotWAL`), and every
  writer in the same process through the VFS; another process's commits
  are not seen and show up as a mismatch at the next start.
- `pclited`: `PCLITE_DB_CONTINUOUS_ANCHOR` names a file with two lines
  (previous, current), written atomically (temporary file, fsync, rename,
  directory fsync). The instance refuses to open when the database matches
  neither line; a missing file starts a new chain, audited as a security
  event. Cost: two small file writes with fsync per commit.
- Rejected alternatives: a hash chain between pages (changing one page
  forces rewriting every following page outside SQLite's journal, and a full
  older copy is still a valid chain); a Merkle tree over page tags (O(log n)
  per page, updated atomically with each transaction, more state than the
  sum needs); computing the anchor by SQL inside the transaction (the ncruces
  build has no `sqlite_dbpage`).

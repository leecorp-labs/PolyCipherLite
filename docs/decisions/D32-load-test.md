# D32. Load test

- **Stage:** 19 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- `bench/load` (Compose service `loadtest`, files on a named volume so
  commits pay their fsync) runs the same workloads on four variants:
  ncruces without encryption, the stock ncruces Adiantum VFS (one layer),
  aeadvfs (AEAD per page plus Adiantum) and aeadvfs with two sealed columns
  through codec (one with a blind index). WAL, `synchronous=NORMAL`, 8
  concurrent readers; rounds interleave the variants and the median is kept,
  because the shared host varies a lot between runs.
- First run, 2026-12-06 (20,000 rows, 5 s per workload, 3 rounds, 32 CPUs,
  Go 1.27.4; operations per second):

  | Variant | point select | range select (50 rows) | insert, 1 per tx | insert, 100 per tx (rows) | mixed reads | mixed writes |
  |---|---|---|---|---|---|---|
  | SQLite (ncruces, no encryption) | 109,706 | 47,037 | 15,541 | 109,133 | 89,610 | 6,141 |
  | ncruces Adiantum VFS (1 layer) | 89,707 | 41,862 | 12,576 | 85,939 | 74,798 | 3,425 |
  | aeadvfs (AEAD + Adiantum) | 83,784 | 39,487 | 11,807 | 58,348 | 66,488 | 2,792 |
  | aeadvfs + sealed columns | 62,752 | 20,652 | 9,642 | 41,396 | 43,486 | 2,572 |

- Reading: the file layer keeps about 76% of plain reads (point) and 84%
  (range); the AEAD pass costs about 7% over Adiantum alone. Batched writes
  pay the most for the file layer (53% of plain), single-row commits less
  (76%), since the fsync dominates them. The largest cost is the value
  layer: opening two sealed values per row takes a further quarter of point
  reads and half of range reads. Next levers (PROPOSALS P14): the value layer first,
  then the tuned WASM build and the writer pattern.

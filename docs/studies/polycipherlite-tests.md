# PolyCipherLite under load, crashes and damage

What the project measured while building versions 0.1 and 0.2: the cost of
each encryption layer, a million rows re-encrypted under traffic, processes
killed half way, damaged files, and the defects these tests found. Every
number here comes from a run of a Compose service of this repository, so
anyone can repeat it ([DEVELOPMENT.md](../DEVELOPMENT.md)). What SQLite
itself does with many writers is in
[sqlite-wal-writes.md](sqlite-wal-writes.md).

**Host of every run:** a shared machine with 32 CPUs, Linux, Docker, Go
1.27; files on a Docker named volume (a real disk, so commits pay their
fsync). The host is shared, so rates vary between runs; compare rows of the
same table, not tables of different days.

## The layers

```
application ── policy (declared tables, keys per column, blind indexes)
             └ codec  (each value sealed, bound to table, column and row)
SQLite (ncruces/go-sqlite3, WASM, no CGO)
             └ aeadvfs (each page: XChaCha20-Poly1305 over Adiantum, anchors)
disk
```

## What each layer costs

`docker compose run --rm --build loadtest`: the same workloads on four
variants, 20,000 rows, 8 readers, 5 s per workload, median of 3 rounds;
operations per second.

| Variant | point select | range select (50 rows) | insert, 1 per tx | insert, 100 per tx (rows) | mixed reads | mixed writes |
|---|---|---|---|---|---|---|
| SQLite, no encryption | 109,706 | 47,037 | 15,541 | 109,133 | 89,610 | 6,141 |
| Adiantum VFS (1 layer) | 89,707 | 41,862 | 12,576 | 85,939 | 74,798 | 3,425 |
| aeadvfs (AEAD + Adiantum) | 83,784 | 39,487 | 11,807 | 58,348 | 66,488 | 2,792 |
| aeadvfs + 2 sealed columns | 62,752 | 20,652 | 9,642 | 41,396 | 43,486 | 2,572 |

(2026-12-06, [D32](../decisions/D32-load-test.md).)

- The file layer keeps about **76% of plain reads** by key and 84% of range
  reads; the authenticated pass costs about 7% over Adiantum alone.
- Single-row commits keep 76%: the fsync dominates them. Batched inserts pay
  the most (53%).
- The value layer is the largest cost: opening two sealed values per row
  takes a further quarter of point reads and half of range reads.
- A second run on 2026-12-14 gave the same picture for reads (aeadvfs
  87,735 point selects against 110,057 plain), but the write columns swung
  by a factor of two between variants, plain SQLite included: on a shared
  host, fsync-bound numbers vary more than the layers differ. Repeat the
  write workloads several times before drawing conclusions.

## A million rows re-encrypted under traffic

`docker compose run --rm --build rekeytest`: 1,000,000 rows, 2,000,000
sealed values, a 413 MB file. A new key, then re-encryption in batches of
500 rows while readers and writers keep going (2026-12-14).

| Step | Result |
|---|---|
| Re-encryption in batches, under traffic | 1,909,567 values in 1 min 41 s (18,936/s), peak heap 111 MB, 21 values changed by writers meanwhile and kept |
| The whole table in one transaction, for comparison | 2,000,000 values in 55 s, **peak heap 902 MB** |
| A copy of the old keys afterwards | opens 0 of 2,000,000 values |
| Backup taken in the middle, process killed, damaged values, damaged file | every case detected or recovered; no wrong value served |

Batches cost about twice the time of one big transaction but use an eighth
of the memory and never hold writers for long, so they are the default
([D38](../decisions/D38-key-rotation-of-run-time-tables.md)).

## Killed half way

`docker compose run --rm --build resiliencetest`: the same 413 MB table;
the process is killed (SIGKILL) during a re-encryption, a restore from
backup and a forced recovery, at 50%, 50%, 90%, 10% and 50% with a block
written only half on disk. After each break, every value is checked.

| Round | Re-encryption broken at | Left under the old key | Confirmed writes kept |
|---|---|---|---|
| 1 (50%) | 1,000,382 of 2,000,000 | 969,144 | 46,205 |
| 2 (50%) | 1,000,700 | 963,695 | 51,542 |
| 3 (90%) | 1,800,150 | 158,586 | 87,462 |
| 4 (10%) | 200,785 | 1,795,239 | 4,178 |
| 5 (50%, half-written block) | passed | | |

In every round: every value opens, every confirmed write is there, and a
restart finishes the job. A restore broken half way leaves either the old
database or the whole backup, and `pclite verify` says plainly that a
restore was interrupted until it runs again.

The same with the real server (`scripts/server-resilience.sh`): pclited
killed 5 times during automatic re-encryption of 200,000 rows (about
390,000 values), at 52%, 92%, 11% and 52%; every row opened with what it
must hold, the 2,000 writes confirmed before each kill were kept, and no
value stayed under the old key.

## Changing the file key of a database in use

`docker compose run --rm rekeytest pcl-rekey filekey`: 4 readers and 2
writers without pause ([D39](../decisions/D39-key-dates-and-the-file-key.md),
2026-12-12).

| Database | Pages moved by 10 s of writes | Rekey in use | Longest write meanwhile | Quiet rekey |
|---|---|---|---|---|
| 25,000 rows, 8 MB | 86% | 0.26 s | 1.1 s | |
| 250,000 rows, 103 MB | 62% | 2.5 s | 3.3 s | 2.7 s |
| 1,000,000 rows, 413 MB | 26% | 9.7 s | 14.7 s, 2 writes refused | 41.9 s |

Small databases (one per tenant, tens of MB) take a file key change at any
time; large ones under constant writing want a quiet moment.

## Defects the tests found

Each one is fixed and has a test that fails without the fix.

| Found by | What happened | Cause | Fix |
|---|---|---|---|
| Rekey of the 413 MB file | "out of memory" | VACUUM's temporary copy in memory, limited to 256 MiB per connection in the WASM build | the copy goes to an encrypted temporary file next to the database |
| A library test | a file opened with an empty VFS name was written **without encryption** | the empty name meant SQLite's default VFS | an empty or unknown VFS name is refused (`ErrVFS`) |
| `restore --replace` run twice in one second | the second run overwrote the damaged files set aside by the first | names by the second only | set-aside names get `-N` |
| A restore killed half way | `verify` reported a rollback | the new anchor was not written yet | a marker file; `verify` says "restore interrupted, run it again" |
| Suite under CPU pressure | a read during a key rotation answered "integrity error" for an intact value | the new key reached sessions one user at a time, and a re-encryption batch could use it before delivery | every session gets the key in one pass; a rotation waits for the batch in progress (0.1.1) |
| Suite under CPU pressure, then the writers study | a writer failed with "database is locked" | the soft WAL limit truncated outside the writers' turn; a truncation holds the write lock while the disk syncs, seconds under load | 0.1.1 truncated only with nothing left to copy, which was not enough; now the soft limit (64 MB) restarts the WAL in the writers' turn: pauses instead of failures ([SQLite study](sqlite-wal-writes.md)) |

## Not measured here

- A power cut of the whole machine: the tests kill the process and damage
  files, but the disk itself keeps what it wrote.
- Weeks of use, databases of tens of GB, many hundreds of clients.
- A review of the cryptography by a third party.
- Rare waits of 6 to 11 s seen through the API on this host's container
  network: the suspect is TCP retransmission on that network (a
  hypothesis, not measured).

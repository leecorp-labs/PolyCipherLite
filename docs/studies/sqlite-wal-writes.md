# SQLite: why some writes wait seconds, and how the WAL grows

A study for any project that writes to SQLite from many goroutines or
threads, encrypted or not. We found writes waiting 10 seconds to more than a
minute while the others went on, and a WAL file growing to almost 1 GB in
30 seconds. This explains why, measures each change, and ends with what to
do. The same table compares plain SQLite with our encrypted VFS: the
problem is SQLite's own, not the encryption's.

## The setup

`docker compose run --rm --build rekeytest pcl-rekey writers`
([bench/rekey/writers.go](../../bench/rekey/writers.go)): a table of
100,000 rows (41 MB), **8 writers** updating rows without pause and **4
readers** reading without pause (the worst case) or pausing 2 ms between
reads, **30 seconds per scenario**. Go, SQLite through
[ncruces/go-sqlite3](https://github.com/ncruces/go-sqlite3) (WASM, no CGO),
WAL mode, `busy_timeout=5000`, on a shared host with 32 CPUs and a Docker
volume on a real disk. Run 2026-12-15, four times; the main table is the
last run, the ranges below it come from all four.

## How SQLite writes, and where the waits come from

1. **One writer at a time.** In WAL mode readers never block writers, but
   only one connection may write at a time. A writer that finds the lock
   taken does not queue: its busy handler sleeps and tries again. Who gets
   the lock next is luck, so one writer can lose many times in a row while
   the others go on (starvation).
2. **The checkpoint runs inside a write.** By default
   (`wal_autocheckpoint=1000`) the commit that pushes the WAL past 1,000
   pages copies the WAL back into the database file before it returns.
   That writer pays for the copy, and holds the write lock meanwhile, so
   every other writer waits too. With an encrypted VFS the copy also
   encrypts every page, so it costs more, but plain SQLite shows the same.
3. **The WAL can only start over when no reader still needs its start.**
   A reader that keeps reading keeps an old snapshot alive; the checkpoint
   copies what it can, but the WAL cannot be reset and keeps growing.
4. **Starting the WAL over syncs the disk under the write lock.** A
   `RESTART` or `TRUNCATE` checkpoint holds the write lock while it syncs.
   On a busy disk that took **3 to 34 seconds** in these runs, even with
   nothing left to copy (the checkpointer held the writers up to 13 s
   for a restart).

## Before and after

`longest` is the longest single write. `WAL max` is the largest the WAL
file got. Below a scenario, `held` is how long the checkpointer held the
writers to start the WAL over. Last of four runs, 2026-12-15:

| Scenario | writes/s | p99 | longest | errors | WAL max |
|---|---|---|---|---|---|
| **Before:** SQLite's checkpoint inside the writes | 4,894 | 22 ms | **5.5 s** | 0 | 576 MB |
| Before, plain SQLite (no encryption) | 8,444 | 12 ms | **12.9 s** | 0 | 994 MB |
| Writers queued in the process only | 1,878 | 110 ms | 0.5 s | 0 | 4 MB |
| Checkpoint in the background only | 5,013 | 25 ms | 102 ms | 0 | 590 MB |
| Queue + background checkpoint | 4,444 | 4.2 ms | **10 ms** | 0 | 523 MB |
| WAL truncated by force every second | 2,695 | 4.0 ms | 3.0 s | 0 | 35 MB |
| **After, as shipped:** queue + background, WAL restarted past 64 MB in the writers' turn, hard limit 1 GB | 3,505 | 4.1 ms | 6.1 s (held 4 times, longest 6.1 s) | 0 | **153 MB** |
| After, no soft limit | 4,493 | 4.1 ms | **12 ms** | 0 | 529 MB |
| After, plain SQLite | 4,968 | 3.5 ms | 5.6 s (held 5 times) | 0 | 161 MB |
| Readers pausing 2 ms: before | 5,999 | 18 ms | **7.7 s** | 0 | 705 MB |
| Readers pausing 2 ms: after, as shipped | 4,614 | 2.3 ms | 6.2 s (held 5 times) | 0 | 182 MB |

Reads were never the problem: their p99 stayed between 0.7 and 5 ms in
every scenario of every run.

**Across the four runs** (same scenarios and host, different load from
other work on the host):

| Scenario | longest write | WAL max |
|---|---|---|
| Before (inline checkpoint) | 5.5 s to 1 min 1.5 s | 436 to 576 MB |
| Before, plain SQLite | 12.9 s to 1 min 23.8 s | 833 to 994 MB |
| Writers queued only | 0.5 to 17.2 s | 4 MB |
| Background checkpoint only | 102 to 149 ms | 461 to 590 MB |
| Queue + background | 10 ms to 2.7 s | 418 to 523 MB |
| WAL truncated by force every second | 3.0 to 34.2 s | 35 to 280 MB |
| Queue + background, no soft limit | 12 to 215 ms | 434 to 671 MB |
| Queue + background, WAL restarted past 64 MB in the writers' turn | 0.6 to 20.6 s, no error | 72 to 419 MB |
| The same, but truncated outside the writers' turn (0.1.x and 0.2.0) | 0.2 to 11.3 s, **1 to 2 failed writes per run** in plain SQLite | 131 to 368 MB |

## What each change does

- **Background checkpoint** (`PRAGMA wal_autocheckpoint=0` on every
  connection, and `PRAGMA wal_checkpoint(PASSIVE)` once a second on a
  connection of its own with `busy_timeout=0`): the longest write fell
  from seconds or minutes to about **0.1 s**, at the same rate. A passive
  checkpoint never takes the write lock and never waits; it copies what
  readers allow.
- **A queue of writers in the process** (a mutex around every write):
  alone it can make things worse (as low as 774 writes/s, waits up to
  17 s), because the inline checkpoint then runs inside the queue and
  everyone waits for it. Together with the background checkpoint it serves
  writers in turn: **p99 from 22 ms to 4 ms**, the longest write as low as
  10 ms.
- **Bounding the WAL** always costs a pause: restarting or truncating it
  holds the write lock while the disk syncs.
  - Doing it **outside** the writers' turn made a writer fail with
    `database is locked` after its 5 s `busy_timeout` (1 to 2 failures per
    run, 3 runs of 3, in plain SQLite).
  - Doing it **inside** the queue removed the failures; each restart holds
    the writers for seconds (up to 20 s once), a few times per 30 s of
    full load, and keeps the WAL near 150 to 400 MB.
  - **Not bounding it** gave the shortest waits (12 to 215 ms) in this
    study, but in pclited's own test of automatic re-encryption with
    writes, slowed by the race detector, a write then failed with
    `database is locked` (1 run of 2; 2 of 2 passed with the bound). Why a
    large WAL leads there was not found.
  - So pclited ships the bound on: the WAL restarts past 64 MB in the
    writers' turn, with a 1 GB hard limit. Pauses, not failures.

## What to do in your project

1. Turn off SQLite's checkpoint inside the writes and run a passive one in
   the background, from its own connection:

   ```go
   // every connection: PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA wal_autocheckpoint=0
   conn, _ := db.Conn(ctx)                          // the checkpointer's own connection
   conn.ExecContext(ctx, "PRAGMA busy_timeout=0")   // it never waits
   for range time.Tick(time.Second) {
       conn.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)")
   }
   ```

2. Send every write of a database through one queue (a mutex is enough in
   one process), so writers take turns instead of sleeping and retrying.
3. Bound the WAL only in the writers' turn: restart it (`PRAGMA
   wal_checkpoint(RESTART)`, never waiting for readers) when the WAL in
   use passes a size and every frame is copied, while holding the queue.
   Never do it outside the queue, and expect a pause of seconds on a busy
   disk.
4. Keep read transactions short: a reader that never lets go keeps the WAL
   growing.
5. Measure on your own disk. On this host, syncs under load took seconds;
   on a quiet local SSD they may take milliseconds, and a soft limit may
   then be cheap.

In PolyCipherLite this is `aeadvfs.StartCheckpointer` and
`policy.WriteQueue` ([SDK](../SDK.md), [D41](../decisions/D41-background-checkpoints-and-write-queue.md)),
with the checkpoint period and both limits set from the web console.

## Related findings

- **VACUUM in memory runs out.** `temp_store=memory` puts VACUUM's
  temporary copy in memory, and the WASM build limits a connection to
  256 MiB: a VACUUM of a 413 MB database failed with "out of memory". Use a
  temporary file for it (`temp_store=FILE`, and `SQLITE_TMPDIR` on a disk
  with room) ([D39](../decisions/D39-key-dates-and-the-file-key.md)).
- **Through an API the waits looked worse.** Through pclited on the same
  host, some requests waited 30 to 150 s (2026-12-11). They were put down
  to the container network, not SQLite: requests and TLS records were lost
  on the way, and once the test client repeated lost requests the waits
  went away. The retransmissions themselves were not captured. Rarer waits
  of 6 to 11 s seen later have the same suspect, not confirmed.

## Measured, and not

- Measured: every number above, with the command above.
- Hypothesis: that the restart's pause is the disk sync (consistent with
  the pause happening with nothing left to copy, but the sync was not
  timed apart).
- Not measured: other disks, other operating systems, other SQLite builds
  (CGO), `synchronous=NORMAL`.

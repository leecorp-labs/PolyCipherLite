# D41. Background checkpoints and a queue of writers

- **Stage:** 27 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

Some writes waited seconds while the others went on (PROPOSALS P14). The
study (`pcl-rekey writers`) showed why: SQLite runs the WAL checkpoint
inside whichever write commits past 1,000 pages, so that request pays for
copying (and sealing) the WAL into the file while the others wait for the
lock; and writers take the lock in no order.

- **Library.** `aeadvfs.StartCheckpointer` runs checkpoints on its own
  connection, in the background: a passive checkpoint every `Every`; above
  `SoftLimit` bytes of WAL in use (frames since its last restart), once
  every frame is copied, a RESTART checkpoint that never waits for readers:
  the WAL is written again from its start and its file stops growing;
  above `HardLimit` bytes of WAL file, a TRUNCATE checkpoint that waits up
  to 5 s for readers and cuts the file to zero. Both run in the writers'
  turn (`Writers.Hold`): a restart or truncation syncs the file while it
  holds SQLite's write lock, seconds on a busy disk, and a writer waiting
  for that lock outside the queue would give up after its busy timeout
  ("database is locked"); in the queue it waits. The database's own checkpoint is turned off with
  `aeadvfs.NoAutoCheckpoint`. Writes go first in the queue: background
  work (`DoLow`, `policy.WithLowPriority`; pclited's re-encryption batches)
  runs when no write waits, or once it has waited 1 s, so it moves on
  under constant writing. `policy.WriteQueue` serves the writes of one
  database in turn (`policy.WithWriteQueue`); off, a write runs at once.
  `Set` changes both while they run; `Stats` gives the WAL size, frames not
  yet checkpointed and the counts.
- **pclited.** Every database of the instance gets a queue and a
  checkpointer. Defaults: checkpoint every 1 s, soft limit 64 MB, hard
  limit 1 GB, queue on (`PCLITE_WAL_CHECKPOINT`, `PCLITE_WAL_SOFT_LIMIT`,
  `PCLITE_WAL_HARD_LIMIT`, `PCLITE_WRITE_QUEUE`; sizes in MB or GB, 0 =
  off). An administrator changes them at run time (`GET`/`PUT
  /v1/settings`, the Settings tab of the web console), and they apply at
  once to every database. They are kept in the reserved table
  `pcl_settings` of the main database, sealed and backed up with it, and
  win over the environment on the next start. Both routes are audited
  (`admin.settings.read`, `admin.settings.change`), refusals too.
- **Bounds.** Checkpoint every 10 ms to 60 s; limits 0 to 1,048,576 MB;
  the hard limit not below the soft one. Out of bounds: 400 `bad_settings`.

Why these defaults, measured 2026-12-12 (8 writers, 4 readers, 100,000
rows, library only): background checkpoints take the longest wait from
11 s to about 100 ms at the same rate; with the queue, p99 falls to 2 to
4 ms. Truncating by force on every round stalls writers 2 to 8 s, so it
runs only past the hard limit; the soft limit keeps the WAL small whenever
readers allow. Through the API (10,000 rows, 8 clients), writes went from
p99 10 to 18 ms with waits up to 1.3 s to p99 near 2.6 to 3.7 ms
(PROPOSALS P14).

Revised 2026-12-15 ([the SQLite study](../studies/sqlite-wal-writes.md)):
the soft limit first truncated without holding the writers, and a writer
could fail after 5 s with "database is locked" (3 runs of 3 in plain
SQLite). Holding the writers and restarting instead of truncating removed
the failures, but each restart held them 3.5 to 13 s on the test disk (it
syncs the file under the write lock), a few times every 30 s of full
load. Without a soft limit the worst write waited 9 to 215 ms in the
writers study, but the server's automatic re-encryption test, slowed by
the race detector, then failed a write with "database is locked" (1 run
of 2; 2 of 2 passed with the soft limit). So the soft limit stays on at
64 MB, restarting in the writers' turn: pauses rather than failures.

Limits: the limits make writers wait rather than let the WAL grow; with readers that never pause, the WAL may still pass the soft
limit between rounds. The queue is per process: another program writing
the same file is not queued.

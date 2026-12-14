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
  `SoftLimit` bytes of WAL, a truncate checkpoint that waits for nobody,
  run only once the passive checkpoint copied every frame (it then just
  resets the WAL; with frames left it would copy them holding the write
  lock, and a writer could wait past its busy timeout); above `HardLimit`, writers
  are held (`Writers.Hold`) and the WAL is truncated, waiting up to 5 s for
  readers. The database's own checkpoint is turned off with
  `aeadvfs.NoAutoCheckpoint`. `policy.WriteQueue` serves the writes of one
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

Limits: the hard limit makes writers wait (up to 5 s) rather than let the
WAL grow; with readers that never pause, the WAL may still pass the soft
limit between rounds. The queue is per process: another program writing
the same file is not queued.

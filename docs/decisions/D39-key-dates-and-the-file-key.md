# D39. Key dates and the file key

- **Stage:** 25 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted (was proposal P23)

For applications that embed the library: when to rotate, and what rotating
the file key costs.

## Key dates

- `keyring.Rotate` records when each key was made (Unix seconds, inside
  the sealed payload, so it is authenticated). `Key.Created` returns it;
  keys from keyrings sealed before have no date (zero time).
- `Keyring.OlderThan(age)` lists the purposes whose active key is older
  than age, or undated: what to rotate. It changes nothing; the library
  never rotates by itself. `WithClock` sets the clock, for tests.
- Dates follow the keys through `Share`, `Import`, `Merge` and sealing;
  `Retire` drops them. pclited keeps its own dates in `pcl_keys` (D38).

## The file key

- After a rotation of the file purpose, every page SQLite writes uses the
  new key; the others keep theirs (each page carries its key id).
- `aeadvfs.RekeyPages` rewrites every page with the active key (VACUUM)
  while the database stays in use, without an anchor (a database being
  written has none that settles; use the continuous anchor).
  `aeadvfs.Rekey` does the same on a quiet database and returns the new
  anchor.
- Both build the new copy in a **temporary file**, encrypted with a
  throwaway key, even on connections with `temp_store=memory`: in memory
  it is limited to SQLite's 256 MiB per connection, and a rekey of a
  413 MB database failed with "out of memory". The file goes to
  `SQLITE_TMPDIR`, which `pclite` and `pclited` set to the directory of
  the database when empty (the images have no `/tmp`). Free space needed:
  about twice the database, for a while.
- A rekey killed half way leaves the database whole, all under the old key
  (VACUUM is one transaction); running it again finishes it.

## Measured

`docker compose run --rm rekeytest pcl-rekey filekey`, 2026-12-12, 4
readers and 2 writers without pause:

| Database | Pages moved by 10 s of writes | Rekey in use | Longest write meanwhile | Quiet rekey with anchor |
|---|---|---|---|---|
| 25,000 rows, 8 MB | 86% | 0.26 s | 1.1 s | |
| 250,000 rows, 103 MB | 62% | 2.5 s | 3.3 s | 2.7 s |
| 1,000,000 rows, 413 MB | 26% | 9.7 s | 14.7 s, 2 writes refused | 41.9 s |

In one more run at 413 MB the rekey in use itself was refused ("database is
locked"): busy writers never left it the database. Reading went on
unaffected in every case.

## So

- Small files (one database per tenant, a few to some tens of MB): rotate
  the file key with `RekeyPages` at any time; writers wait well under a
  second to a few seconds.
- Large files under constant writing: run it in a quiet moment or with the
  writers paused, or accept that it may be refused and try again. Doing it
  a few pages at a time is not possible safely without changing SQLite
  (a page rewritten in place, outside the WAL, would not survive a crash).
- Key id 1 of a file purpose stays: it derives the outer (Adiantum) layer
  and the anchor key (D26).

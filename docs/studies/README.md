# Studies

Measurements made while building PolyCipherLite, kept so others can reuse
them and repeat them. Each study says how it was measured, with which
command, on which machine, and separates what was measured from what is
only a hypothesis.

| Study | About | Useful for |
|---|---|---|
| [sqlite-wal-writes.md](sqlite-wal-writes.md) | Why some SQLite writes wait seconds while others go on, how the WAL grows with readers that never pause, and what fixed it: checkpoints in the background, a queue of writers, and the right way to bound the WAL | any Go or SQLite project with many writers, encrypted or not |
| [polycipherlite-tests.md](polycipherlite-tests.md) | The cost of each encryption layer, a million rows re-encrypted under traffic, processes killed half way, damaged files, and the defects these tests found | anyone weighing PolyCipherLite, or building something similar |

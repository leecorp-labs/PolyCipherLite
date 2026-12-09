# D11. Table encryption: `codec.Table`

- **Stage:** 5 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- One key for every column of a table, purpose `table:<name>`; one rotation
  covers the whole table. `Table.Column(name)` returns a `Column` sharing that
  key; the column name stays in the associated data and in the blind-index
  key label, so values cannot move between columns and equal values in two
  columns get different indexes.
- Row-as-blob is a non-goal (NON-GOALS, 2026-12-03); another file attached
  with ATTACH is D31.

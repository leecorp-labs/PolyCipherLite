# D44. Links between tables

- **Stage:** 28 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

A table points to the rows of another through the other's row key, in one
of two ways chosen per column (`policy.Column.References`):

- **Link by id** (plaintext column). Stored in plain, declared as a SQL
  foreign key `REFERENCES <table>(<row key>)` (with INTEGER type when the
  target key is automatic, so values compare equal). Joins are direct;
  SQLite refuses a value with no target and the delete of a row others
  point to (409 `linked` in pclited), on connections with
  `PRAGMA foreign_keys=ON`, which pclited always sets.
- **Blind link** (encrypted column). The target's row key is sealed like
  any encrypted value, with an optional blind index to find the rows that
  point to one (`FindBy`). Without the column key nobody, the SQL console
  included, sees which row it points to. Joins in SQL are not possible;
  deleting the target is not checked.

In both, `Insert` and `Update` refuse a value that is not a row key of the
target (`ErrLinkTarget`, 409 `link_target` in pclited): the check runs in the
write's turn of the queue (D41). The target must be a table of the same
database (policy validation); a table may point to itself. Tables already
created keep their columns: a link is declared when the table is created.

Why both: the link by id keeps SQL integrity and joins, at the price of a
visible relation in the file (still sealed on disk by `aeadvfs`); the blind
link hides the relation from whoever reads the database without the key,
at the price of integrity on delete.

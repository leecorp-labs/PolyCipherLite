// Package polycipherlite provides layered encryption for SQLite in pure Go.
//
// The layers are independent and can be combined:
//
//   - whole database file (page-level, through a SQLite VFS);
//   - whole table (separate attached file with its own key, or row as an
//     encrypted blob);
//   - column or single cell (value-level AEAD bound to its position).
//
// The project is in its initial stage: no layer is implemented yet. See
// ROADMAP.md for the planned stages and ARCHITECTURE.md for the design.
package polycipherlite

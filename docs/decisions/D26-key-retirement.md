# D26. Key retirement

- **Stage:** 13 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- `keyring.Retire(purpose, id)` removes an old key (never the active one)
  and emits `retire`; ids may then have gaps. The keyring cannot know
  whether data still uses the key, so the proof comes from the data:
  - file layer: `aeadvfs.KeyUsage` checkpoints and counts the key id of
    every page (PRAGMA `pcl_key_usage`, under the write lock);
    `aeadvfs.Rekey` runs VACUUM so every page is sealed again with the
    active key, and returns the new anchor;
  - value layer: `policy.DB.KeyUsage` reads the key id in each sealed
    cell (readable without the key); `policy.DB.Reencrypt` seals again,
    one transaction per table, the cells under older keys;
    `policy.DB.CheckRetire` refuses a key still in use.
- Key 1 is a derivation root and stays: of a file purpose it derives the
  anchor key; of a column or table purpose with a blind index it derives the
  index key. Purposes outside `file:`, `column:` and `table:` (for example
  `server:*`) cannot be proven unused and are refused by the CLI.
- `pclite rekey [--policy]` and `pclite keyring retire --id` (with `--db`,
  and `--policy --db-purpose` for value keys) wrap the flow; the keyring
  file is sealed again under the same passphrase.
- Limits: copies made earlier (user keyrings from `Share`, old sealed
  files, backups) keep the key; re-share or re-issue them. In WAL mode the
  checkpoint already re-seals the pages it copies with the active key.
  `Reencrypt` holds the changes of one table in memory.

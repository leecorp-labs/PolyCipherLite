# D22. Permanent seal

- **Stage:** 10c ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- Rule: once enabled, the seal cannot be undone by configuration.
  Enabling it (`pclite seal --enable --socket`, or the first typed opening
  with `PCLITE_SEAL=on`) re-seals the server keyring under the sealed
  passphrase, adds the purpose `server:sealed` inside it and writes the
  marker `<keyring>.sealed`. Both files are written atomically.
- Enforcement is cryptographic: the old passphrase no longer opens the
  keyring, and a keyring carrying `server:sealed` refuses to open from a
  file (`ErrSealedKeyring`) even with the right passphrase, so the sealed
  passphrase is always typed. Removing the marker file only changes how the
  server starts; it does not reopen the file path.
- Start: sealed when `PCLITE_SEAL=on`, when the marker exists or when there is
  no passphrase file; otherwise the file is tried, and a sealed keyring or a
  wrong passphrase leaves the server sealed and waiting instead of stopping.
  The unseal socket and routes are always available.
- Enabling while the instance runs open closes it at once (sessions ended,
  keys wiped). There is no "disable": turning the seal off again would need a
  new decision.

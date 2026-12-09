# D34. Passphrase length

- **Stage:** 21 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- New passphrases have a minimum and a maximum length, counted in
  characters, not bytes (`internal/passrule`):
  - **24** for the server's secrets: the server keyring (`pclite keyring
    init`), its passphrase file (`pclite passfile`) and the sealed
    passphrase (`pclite seal --enable`, and the socket op `enable` itself,
    so a client that skips `pclite` meets the same rule);
  - **16** for users (`pclite user add`, `pclite keyring share`);
  - **512** at most for any of them, which bounds the work of each
    derivation.
- Why more for the server: its keyring is a file that can be copied and
  attacked offline, where no attempt limit applies. A user keyring also
  needs the instance pepper, and online logins are limited
  ([D17](D17-users-and-login.md)). One guess costs about 54 ms and 64 MiB
  per core with the default Argon2id cost (`BenchmarkGuessPassphrase`).
- References: NIST SP 800-63B revision 4 (15 characters for a single
  factor), OWASP ASVS 4 and PCI DSS 4 (12); the project asks for more.
- Any character is allowed, spaces and accents included; no mix of kinds is
  required (length matters more than kinds). No list of common or leaked
  passphrases for now.
- Existing passphrases are never checked: they keep opening. Login and
  unseal only check that the passphrase opens the keyring.

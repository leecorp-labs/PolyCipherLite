# D23. Login exchange

- **Stage:** 10d ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- Rule: the web login protects the passphrase the same way as the
  remote unseal. `POST /v1/login/start` hands out a one-time X25519 key
  (pool of 256, 60 s, at most 20 starts per address per minute);
  `POST /v1/login` takes `{user, id, public_key, nonce, ciphertext}`.
- `internal/unsealx` now names the use in the HKDF info (`pclited/unseal/1`,
  `pclited/login/1`) and binds the user in the AAD (`id 0x00 user`): a login
  message opens for no other user and never as an unseal, and vice versa.
  Each exchange is consumed by its first use, even a failed one.
- After the exchange the login is the same as before (limits before Argon2id,
  decoy, grants, audit `auth.login`); a bad exchange is audited too and
  answers `bad_login_exchange` without touching the per-user counter (no key
  derivation runs).
- The plain passphrase (the old format) stays accepted by default;
  `PCLITE_LOGIN_PLAINTEXT=off` refuses it (`403 login_plaintext_off`) and
  leaves only the exchange. The default is meant to flip to `off` later. A
  request with both forms is invalid.
- `pclite sql` uses the exchange; the CLI and the server share the pending
  pool type `unsealx.Pool`.

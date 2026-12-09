# D17. Users and login

- **Stage:** 9c ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- A user is `<users>/<name>.keyring`: the purposes granted from the server
  keyring (`keyring.Share`), sealed with the user's passphrase and the
  instance pepper (`pclite user add`). Names are validated
  (`internal/serverkeys`), so they never form a path.
- `POST /v1/login` (`user`, `passphrase`): checks, in order, the attempts of
  the address (20 per minute), the failures of the user (5 per 15 minutes
  lock it), a free key-derivation slot (4 at once) and only then Argon2id.
  Unknown users open a decoy keyring of the same cost and get the same
  answer as wrong passphrases. Success returns a random 32-byte token; the
  server keeps only its SHA-256.
- Sessions hold the user keyring in memory only; they end after the idle
  time (`PCLITE_SESSION_TTL`, default 15 min), 8 h after login, on
  `POST /v1/logout` or on shutdown, and their keys are wiped. `GET
  /v1/session` returns the user, expiry and purposes.
- `X-Forwarded-For` is honored only from a client with a verified
  certificate (the proxy under mTLS); otherwise it could be forged to dodge
  the per-address limit.
- Every attempt, lockout, logout and expiry is audited with user and
  address; failures are security events (see also [D24](D24-access-strikes.md)).

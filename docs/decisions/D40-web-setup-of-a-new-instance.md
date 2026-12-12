# D40. Web setup of a new instance

- **Stage:** 26 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

For an instance published as a web management interface, the first setup
can be done from the browser instead of with `pclite`.

- `PCLITE_WEB_SETUP` (default `off`). With `off`, an instance without a
  server keyring is created only locally with `pclite` (`keyring init`,
  `keyring rotate`, `user add`), and pclited refuses to start without one,
  saying so. With `on`, a new instance starts sealed and waits for its setup
  at `/console/setup.html`; the sign-in and unseal pages link to it.
- One form, once: the unseal passphrase (24 characters or more, typed
  twice) and the first administrator (name, passphrase of 16 or more, typed
  twice). Both passphrases travel together sealed for a one-time key
  (`POST /v1/setup/start`, use `pclited/setup/1`, bound to the
  administrator name; no plain form). `GET /v1/setup` tells whether setup
  is still to be done.
- The server creates the server keyring (the file key of every database,
  the pepper key, and the seal mark: sealed for good) and the administrator
  with the grants `admin`, `tables`, `sql` and `queries`, then opens the
  instance with the unseal passphrase. The keyring is written last, with
  an exclusive create: setup is done once, even under concurrent requests,
  and a failure on the way leaves the instance still to be set up.
- Afterwards the setup routes refuse (`already_set_up`); the unseal
  passphrase is never stored: after every restart someone opens the
  instance at `/console/unseal.html` (D21). A passphrase file, even
  configured, does not open it (D22).
- The page says it plainly: the screen appears once; the unseal passphrase
  is not stored; if it is lost, nothing can be recovered, neither the data
  nor the administrator; a lost administrator passphrase can be replaced
  only with the unseal passphrase (`pclite user add`).
- Audited as `setup.create` (security), refusals too.
- Risk: while a published instance is not set up, whoever reaches the page
  first sets it up. Turn `PCLITE_WEB_SETUP` on only for an instance you set
  up right after publishing it, or keep it off and use `pclite`.

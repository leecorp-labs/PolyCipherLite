# D42. Settings at run time and the emergency seal

- **Stage:** 28 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

An administrator changes, from the web console (Settings tab) or the API,
the settings that used to need a restart, and can seal the instance at once.

- **Groups.** `writes` (D41), `rotation` (key age, manual or automatic
  re-encryption, interval, budget, batch, time window: D38) and `access`
  (idle session lifetime, strikes and their window: D24, plain passphrase
  at login). `GET /v1/settings` answers them with the groups saved;
  `PUT /v1/settings` carries one or more groups, each checked against the
  bounds of its `PCLITE_*` variable (400 `bad_settings`), saved in
  `pcl_settings` of the main database and applied at once. A saved group
  wins over the environment on the next start; the others keep following
  it.
- **Applied at once.** The schedule wakes up with the new settings (a
  cycle runs right away; with both rotation by age and the automatic mode
  off it only waits). Live sessions get the new lifetime at their next
  request; the new strike limit counts from the next strike. Turning the
  plain login off refuses the next plain login; the console and `pclite`
  use the exchange and keep working.
- **Emergency seal.** `POST /v1/seal` (admin) ends every session, stops the
  schedule and closes the databases; the console goes to the unseal page,
  and only the unseal passphrase opens the instance again (D21). With a
  passphrase file configured, a restart of the server opens it again by
  itself: for a lasting seal, remove that file or use the permanent seal
  (D22).
- Audited: `admin.settings.read`, `admin.settings.change` (with the groups
  changed), `admin.seal` and `seal.seal`, refusals too.

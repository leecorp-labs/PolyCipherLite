# D45. Roles (groups of grants)

- **Stage:** 29 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

An administrator defines a group once (a role on the server, "group" in the
web console) and links users to it, instead of repeating the same tables
and columns for each user.

- **What a role holds.** Tables of any database with their role
  (`"<table>"` in the main database, `"<db>.<table>"` in the others), the
  encrypted columns its members may open (`decrypt`), the SQL console and
  named queries. Administration (admin, create tables, query admin) is given
  only to users, never through a role.
- **Where.** In the reserved table `pcl_roles` of the main database,
  cached in memory. A user's grants file names its roles (`roles`); it does
  not copy what they give.
- **In force.** At every login, and for every API key (D47), the server
  adds the grants of the user's roles to its own; the higher table role
  wins. The user's envelope and those of its API keys hold the keys of the
  roles' columns too.
- **Changes reach members at once.** Changing or deleting a role rewrites
  its members' envelopes and ends their sessions; deleting it also unlinks
  them. Columns a member can no longer open get new keys, as when a user's
  own grants are reduced (D38).
- **API.** `GET /v1/roles` (with members), `PUT`/`DELETE /v1/roles/{name}`;
  users are linked with `roles` in `POST /v1/users` and
  `PUT /v1/users/{name}`; `GET /v1/users` shows each user's roles and what
  is in force. Admin only, audited (`admin.roles`, `admin.role`,
  `admin.role_delete`), refusals too.
- **Console.** The Users tab shows the grants of every database, grouped
  by database, in the user form and in the group form.

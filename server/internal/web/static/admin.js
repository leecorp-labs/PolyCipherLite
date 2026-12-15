// Administration panes of the web console (ARCHITECTURE D35, D36, D37):
// list and create users, change their roles and the
// encrypted columns they may open, unblock and revoke, and the list of API
// routes. No key is ever named: the server creates and delivers them. The
// server checks every action again; these panes only show what the session
// may do. Every value is written as text.

import { ADMIN_INFO, sealFor } from "./exchange.js";
import { initSettings, loadSettings } from "./settings.js";
import { initTables, showTablesPane } from "./tables.js";
import { initKeys, loadKeys as loadAPIKeys } from "./keys.js";
import { initGrants, loadDatabases, buildGrid, readGrid, fillGrid, clearGrid, summary } from "./grants.js";
import { initGroups, showGroups } from "./groups.js";
import { initMonitor, startMonitor, stopMonitor } from "./monitor.js";

let ctx; // { api, t, say, handle, dbPath, refresh }
const $ = (id) => document.getElementById(id);

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

function row(cells, head) {
  const tr = document.createElement("tr");
  for (const c of cells) {
    const td = el(head ? "th" : "td");
    if (c instanceof Node) td.append(c); else td.textContent = c;
    tr.append(td);
  }
  return tr;
}

// secret seals a passphrase for a one-time key, bound to the operation; a
// browser without X25519 sends it in plain (refused unless the server allows it).
async function secret(op, passphrase) {
  try {
    const start = await ctx.api("POST", "/v1/admin/start", {});
    return { sealed: await sealFor(start.public_key, start.id, ADMIN_INFO, op, passphrase) };
  } catch (e) {
    if (e.status) throw e;
    return { passphrase };
  }
}

// ---- users ----------------------------------------------------------------

let editing = null; // the user whose grants are being changed

// loadUsers lists the users and prepares the forms: the grants grid of every
// database for users and groups, and the groups a user may join.
async function loadUsers() {
  const [users, dbs, roles] = await Promise.all([ctx.api("GET", "/v1/users"), loadDatabases(), ctx.api("GET", "/v1/roles")]);
  const list = $("users-list");
  list.replaceChildren(row([ctx.t("web.user"), ctx.t("web.groups"), ctx.t("web.roles"), ctx.t("web.extra"), ctx.t("web.state"), ""], true));
  for (const u of users.users) list.append(userRow(u));
  buildGrid($("nu-grid"), dbs);
  groupBoxes(roles.roles);
  await showGroups(dbs, roles.roles);
}

// groupBoxes offers every group in the user form.
function groupBoxes(roles) {
  const box = $("nu-groups");
  box.replaceChildren();
  $("nu-groups-none").hidden = roles.length > 0;
  for (const r of roles) {
    const l = el("label", undefined, "inline");
    const c = el("input");
    c.type = "checkbox";
    c.value = r.name;
    l.append(c, " " + r.name);
    if (r.description) l.title = r.description;
    box.append(l);
  }
}

// userExtra lists the grants of a user beyond table roles.
function userExtra(u) {
  return [u.sql && "SQL", u.query_admin && ctx.t("web.grant_queries"), u.create_tables && ctx.t("web.grant_tables"), u.admin && "admin",
    ...u.queries.map((q) => "query:" + q), u.decrypt.length && ctx.t("web.decrypt") + ": " + u.decrypt.join(" ")]
    .filter(Boolean).join(", ") || "—";
}

function userState(u) {
  if (u.revoked) return ctx.t("web.revoked");
  if (u.blocked) return ctx.t("web.blocked");
  return ctx.t(u.broken ? "web.broken" : "web.active");
}

// userRow is one line of the users list: own table roles, and those the
// groups add, with the actions that apply.
function userRow(u) {
  const own = summary(u.tables);
  const inForce = u.effective ? summary(u.effective.tables) : own;
  const tables = inForce === own ? own : own + " | " + ctx.t("web.with_groups") + ": " + inForce;
  const ops = [["web.edit_roles", () => editUser(u)]];
  if (u.blocked) ops.push(["web.unblock", () => act(u.name, "unblock")]);
  if (!u.revoked) ops.push(["web.revoke", () => act(u.name, "revoke")]);
  const actions = el("span");
  for (const [label, fn] of ops) {
    const b = el("button", ctx.t(label), label === "web.revoke" ? "danger" : "secondary");
    b.type = "button";
    b.addEventListener("click", () => fn().catch(ctx.handle));
    actions.append(b);
  }
  const tr = row([u.name, u.roles.join(", ") || "—", tables, userExtra(u), userState(u), actions]);
  tr.lastChild.className = "actions";
  return tr;
}

async function act(name, op) {
  if (op === "revoke" && !window.confirm(ctx.t("web.confirm_revoke") + " " + name)) return;
  await ctx.api("POST", "/v1/users/" + encodeURIComponent(name) + "/" + op);
  ctx.say(ctx.t("web.done"));
  await loadUsers();
}

function grantsFromForm() {
  const { tables, decrypt } = readGrid($("nu-grid"));
  const queries = $("nu-queries").value.split(",").map((q) => q.trim()).filter(Boolean);
  const roles = [...$("nu-groups").querySelectorAll("input:checked")].map((c) => c.value);
  return { tables, sql: $("nu-sql").checked, query_admin: $("nu-qadmin").checked, admin: $("nu-admin").checked,
    create_tables: $("nu-tables").checked, queries, decrypt, roles };
}

function editUser(u) {
  editing = u.name;
  $("nu-name").value = u.name;
  $("nu-name").disabled = true;
  for (const e of document.querySelectorAll("#pane-users .new-only")) e.hidden = true;
  fillGrid($("nu-grid"), u.tables, u.decrypt);
  for (const c of $("nu-groups").querySelectorAll("input")) c.checked = u.roles.includes(c.value);
  $("nu-sql").checked = u.sql;
  $("nu-qadmin").checked = u.query_admin;
  $("nu-admin").checked = u.admin;
  $("nu-tables").checked = u.create_tables;
  $("nu-queries").value = u.queries.join(", ");
  $("nu-title").textContent = ctx.t("web.edit_roles") + ": " + u.name;
  $("nu-save").textContent = ctx.t("web.save_roles");
  $("nu-cancel").hidden = false;
  $("nu-title").scrollIntoView();
  return Promise.resolve();
}

function resetUserForm() {
  editing = null;
  $("nu-name").value = "";
  $("nu-name").disabled = false;
  $("nu-pass").value = "";
  $("nu-pass2").value = "";
  for (const e of document.querySelectorAll("#pane-users .new-only")) e.hidden = false;
  for (const box of $("nu-form").querySelectorAll("input[type=checkbox]")) box.checked = false;
  clearGrid($("nu-grid"));
  $("nu-queries").value = "";
  $("nu-title").textContent = ctx.t("web.new_user");
  $("nu-save").textContent = ctx.t("web.create_user");
  $("nu-cancel").hidden = true;
}

async function saveUser() {
  let res;
  if (editing) {
    res = await ctx.api("PUT", "/v1/users/" + encodeURIComponent(editing), grantsFromForm());
  } else {
    const name = $("nu-name").value.trim();
    if ($("nu-pass").value !== $("nu-pass2").value) throw new Error(ctx.t("web.mismatch"));
    const passphrase = await secret("user:" + name, $("nu-pass").value);
    $("nu-pass").value = "";
    $("nu-pass2").value = "";
    await ctx.api("POST", "/v1/users", { name, ...grantsFromForm(), passphrase });
  }
  ctx.say(rotatedText(res));
  resetUserForm();
  await loadUsers();
}

// rotatedText tells which tables got new keys because access was taken away.
export function rotatedText(res) {
  const rotated = (res && res.rotated) || [];
  return rotated.length ? ctx.t("web.done") + " " + ctx.t("web.rotated_after") + " " + rotated.join(", ") : ctx.t("web.done");
}

// ---- API routes -----------------------------------------------------------

async function loadRoutes() {
  const res = await ctx.api("GET", "/v1/routes");
  $("routes").replaceChildren(row([ctx.t("web.method"), ctx.t("web.path")], true),
    ...res.routes.map((r) => row([r.method, r.path])));
}

// ---- setup ----------------------------------------------------------------

// initAdmin wires the panes once; show(tab) loads a pane when it opens.
export function initAdmin(context) {
  ctx = context;
  $("nu-save").addEventListener("click", () => saveUser().catch(ctx.handle));
  $("nu-cancel").addEventListener("click", resetUserForm);
  initSettings(context);
  initTables(context);
  initKeys(context);
  initGrants(context);
  initGroups(context, () => loadUsers(), rotatedText);
  initMonitor(context);
}

export async function show(tab) {
  if (tab === "monitor") await startMonitor(); else stopMonitor();
  if (tab === "tables") await showTablesPane();
  if (tab === "users") { resetUserForm(); await loadUsers(); }
  if (tab === "settings") await loadSettings();
  if (tab === "keys") await loadAPIKeys();
  if (tab === "api") await loadRoutes();
}

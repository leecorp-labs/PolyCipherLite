// Administration panes of the web console (ARCHITECTURE D35, D36, D37):
// create a table, list and create users, change their roles and the
// encrypted columns they may open, unblock and revoke, and the list of API
// routes. No key is ever named: the server creates and delivers them. The
// server checks every action again; these panes only show what the session
// may do. Every value is written as text.

import { ADMIN_INFO, sealFor } from "./exchange.js";
import { initSettings, loadSettings } from "./settings.js";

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

// ---- tables ---------------------------------------------------------------

function columnRow(name = "", encrypted = false, index = "") {
  const n = el("input"); n.value = name; n.placeholder = "name";
  const enc = el("input"); enc.type = "checkbox"; enc.checked = encrypted;
  const idx = el("input"); idx.value = index; idx.placeholder = "name_idx"; idx.disabled = !encrypted;
  enc.addEventListener("change", () => { idx.disabled = !enc.checked; if (!enc.checked) idx.value = ""; });
  const del = el("button", "×", "secondary"); del.type = "button";
  const tr = row([n, enc, idx, del]);
  del.addEventListener("click", () => tr.remove());
  tr.read = () => ({ name: n.value.trim(), encrypted: enc.checked, index: idx.value.trim() });
  return tr;
}

function resetTableForm() {
  $("nt-columns").replaceChildren(row([ctx.t("web.col_name"), ctx.t("web.encrypted_q"), ctx.t("web.col_index"), ""], true),
    columnRow("name", true, "name_idx"), columnRow("note", false));
}

async function createTable() {
  const columns = [...$("nt-columns").querySelectorAll("tr")].filter((tr) => tr.read).map((tr) => tr.read()).filter((c) => c.name);
  const name = $("nt-name").value.trim();
  const body = { name, row_key: $("nt-key").value.trim(), auto_increment: $("nt-auto").checked, table_key: $("nt-tablekey").checked, columns };
  await ctx.api("POST", ctx.dbPath() + "/tables", body);
  ctx.say(ctx.t("web.table_created") + " " + name);
  resetTableForm();
  $("nt-name").value = "";
  await ctx.refresh();
}

// ---- users ----------------------------------------------------------------

let editing = null; // the user whose roles are being changed

async function loadUsers() {
  const [users, tables] = await Promise.all([ctx.api("GET", "/v1/users"), ctx.api("GET", ctx.dbPath() + "/tables?all=1")]);
  const list = $("users-list");
  list.replaceChildren(row([ctx.t("web.user"), ctx.t("web.roles"), ctx.t("web.extra"), ctx.t("web.state"), ""], true));
  for (const u of users.users) list.append(userRow(u));
  $("nu-roles").replaceChildren(row([ctx.t("web.table_name"), ctx.t("web.roles"), ctx.t("web.decrypt")], true), ...tables.tables.map((tb) => {
    const sel = el("select"); sel.dataset.grant = tb.grant;
    for (const r of ["", "read", "write", "delete"]) {
      const o = el("option", r ? ctx.t("web.role." + r) : "—"); o.value = r; sel.append(o);
    }
    return row([tb.grant, sel, decryptBoxes(tb)]);
  }));
}

// decryptBoxes offers the encrypted columns of a table: one box per column,
// or one for the whole table when it is under a single table key.
function decryptBoxes(tb) {
  const span = el("span", undefined, "decrypt");
  span.dataset.grant = tb.grant;
  const enc = tb.columns.filter((c) => c.kind === "encrypted");
  const items = enc.length && enc[0].table_key ? [[tb.grant, "*"]] : enc.map((c) => [tb.grant + ":" + c.name, c.name]);
  for (const [value, label] of items) {
    const l = el("label");
    const box = el("input"); box.type = "checkbox"; box.value = value;
    l.append(box, " " + label);
    span.append(l);
  }
  if (!items.length) span.textContent = "—";
  return span;
}

// decryptFromForm returns the checked columns, a whole table when all of
// its columns are checked.
function decryptFromForm() {
  const out = [];
  for (const span of $("nu-roles").querySelectorAll("span.decrypt")) {
    const boxes = [...span.querySelectorAll("input")];
    const on = boxes.filter((b) => b.checked).map((b) => b.value);
    if (boxes.length > 1 && on.length === boxes.length) out.push(span.dataset.grant); else out.push(...on);
  }
  return out;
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

// userRow is one line of the users list, with the actions that apply.
function userRow(u) {
  const roles = Object.entries(u.tables).map(([k, v]) => k + ": " + ctx.t("web.role." + v)).join("; ") || "—";
  const extra = userExtra(u);
  const state = userState(u);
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
  const tr = row([u.name, roles, extra, state, actions]);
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
  const tables = {};
  for (const sel of $("nu-roles").querySelectorAll("select")) if (sel.value) tables[sel.dataset.grant] = sel.value;
  const queries = $("nu-queries").value.split(",").map((q) => q.trim()).filter(Boolean);
  return { tables, sql: $("nu-sql").checked, query_admin: $("nu-qadmin").checked, admin: $("nu-admin").checked,
    create_tables: $("nu-tables").checked, queries, decrypt: decryptFromForm() };
}

function editUser(u) {
  editing = u.name;
  $("nu-name").value = u.name; $("nu-name").disabled = true;
  for (const e of document.querySelectorAll("#pane-users .new-only")) e.hidden = true;
  for (const sel of $("nu-roles").querySelectorAll("select")) sel.value = u.tables[sel.dataset.grant] || "";
  $("nu-sql").checked = u.sql; $("nu-qadmin").checked = u.query_admin; $("nu-admin").checked = u.admin;
  $("nu-tables").checked = u.create_tables;
  for (const span of $("nu-roles").querySelectorAll("span.decrypt")) {
    const whole = u.decrypt.includes(span.dataset.grant);
    for (const box of span.querySelectorAll("input")) box.checked = whole || u.decrypt.includes(box.value);
  }
  $("nu-queries").value = u.queries.join(", ");
  $("nu-title").textContent = ctx.t("web.edit_roles") + ": " + u.name;
  $("nu-save").textContent = ctx.t("web.save_roles");
  $("nu-cancel").hidden = false;
  $("nu-title").scrollIntoView();
  return Promise.resolve();
}

function resetUserForm() {
  editing = null;
  $("nu-name").value = ""; $("nu-name").disabled = false;
  $("nu-pass").value = ""; $("nu-pass2").value = "";
  for (const e of document.querySelectorAll("#pane-users .new-only")) e.hidden = false;
  for (const box of $("pane-users").querySelectorAll("input[type=checkbox]")) box.checked = false;
  for (const sel of $("nu-roles").querySelectorAll("select")) sel.value = "";
  $("nu-queries").value = "";
  $("nu-title").textContent = ctx.t("web.new_user");
  $("nu-save").textContent = ctx.t("web.create_user");
  $("nu-cancel").hidden = true;
}

async function saveUser() {
  if (editing) {
    await ctx.api("PUT", "/v1/users/" + encodeURIComponent(editing), grantsFromForm());
  } else {
    const name = $("nu-name").value.trim();
    if ($("nu-pass").value !== $("nu-pass2").value) throw new Error(ctx.t("web.mismatch"));
    const passphrase = await secret("user:" + name, $("nu-pass").value);
    $("nu-pass").value = ""; $("nu-pass2").value = "";
    await ctx.api("POST", "/v1/users", { name, ...grantsFromForm(), passphrase });
  }
  ctx.say(ctx.t("web.done"));
  resetUserForm();
  await loadUsers();
}

// ---- API routes -----------------------------------------------------------

async function loadRoutes() {
  const res = await ctx.api("GET", "/v1/routes");
  $("routes").replaceChildren(row([ctx.t("web.method"), ctx.t("web.path")], true),
    ...res.routes.map((r) => row([r.method, r.path])));
}

// ---- table keys (D38) -----------------------------------------------------

// loadKeys lists the tables of the database that have encrypted columns,
// with their key operations (administrators only).
async function loadKeys() {
  const res = await ctx.api("GET", ctx.dbPath() + "/tables?all=1");
  const list = $("keys-list");
  list.replaceChildren(row([ctx.t("web.table_name"), ctx.t("web.keys_state"), ""], true));
  for (const tb of res.tables.filter((x) => x.columns.some((c) => c.kind === "encrypted"))) list.append(keyRow(tb.name));
}

function keyRow(name) {
  const state = el("span", "—");
  const path = ctx.dbPath() + "/tables/" + encodeURIComponent(name);
  const ops = [
    ["web.keys_pending", "secondary", () => pending(path, state)],
    ["web.keys_rotate", "secondary", () => rotate(path, name, state)],
    ["web.keys_reencrypt", "", () => reencrypt(path, state)],
  ];
  const actions = el("span");
  for (const [label, cls, fn] of ops) {
    const b = el("button", ctx.t(label), cls);
    b.type = "button";
    b.addEventListener("click", () => {
      for (const x of actions.querySelectorAll("button")) x.disabled = true;
      fn().catch(ctx.handle).finally(() => { for (const x of actions.querySelectorAll("button")) x.disabled = false; });
    });
    actions.append(b);
  }
  const tr = row([name, state, actions]);
  tr.lastChild.className = "actions";
  return tr;
}

async function pending(path, state) {
  const res = await ctx.api("GET", path + "/reencrypt");
  state.textContent = res.pending === 0 ? ctx.t("web.keys_all_new") : res.pending + " " + ctx.t("web.keys_left");
}

async function rotate(path, name, state) {
  if (!window.confirm(ctx.t("web.keys_confirm") + " " + name)) return;
  await ctx.api("POST", path + "/rotate");
  ctx.say(ctx.t("web.keys_rotated"));
  await pending(path, state);
}

// reencrypt calls the route until the whole table is covered; each call
// runs at most 20 seconds on the server.
async function reencrypt(path, state) {
  let total = 0;
  let unreadable = 0;
  for (;;) {
    const res = await ctx.api("POST", path + "/reencrypt");
    total += res.values;
    unreadable += res.unreadable;
    state.textContent = total + " " + ctx.t("web.keys_done_so_far");
    if (res.done) break;
  }
  ctx.say(unreadable ? unreadable + " " + ctx.t("web.keys_unreadable") : ctx.t("web.done"));
  await pending(path, state);
}

// ---- setup ----------------------------------------------------------------

// initAdmin wires the panes once; show(tab) loads a pane when it opens.
export function initAdmin(context) {
  ctx = context;
  $("nt-add").addEventListener("click", () => $("nt-columns").append(columnRow()));
  $("nt-create").addEventListener("click", () => createTable().catch(ctx.handle));
  $("nu-save").addEventListener("click", () => saveUser().catch(ctx.handle));
  $("nu-cancel").addEventListener("click", resetUserForm);
  resetTableForm();
  initSettings(context);
}

export async function show(tab) {
  if (tab === "tables") {
    resetTableForm();
    if (!$("keys-section").hidden) await loadKeys(); // administrators only
  }
  if (tab === "users") { resetUserForm(); await loadUsers(); }
  if (tab === "settings") await loadSettings();
  if (tab === "api") await loadRoutes();
}

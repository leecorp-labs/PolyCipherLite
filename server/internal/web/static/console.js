// Web SQL console of pclited (ARCHITECTURE D27): login through the one-time
// exchange, the tables the session can read, and read-only queries on
// POST /v1/sql. The token lives only in this page's memory. Every value is
// written with textContent, never as HTML.

import { LOGIN_INFO, sealFor } from "./exchange.js";
import { initAdmin, show } from "./admin.js";

const $ = (id) => document.getElementById(id);
const lang = navigator.language || "en";
let texts = {};
let token = "";
let databases = []; // [{name, default, tables: {table: role}}] from /v1/session
let named = []; // named queries of the selected database
let current = null; // the named query shown
let queryAdmin = false;
let admin = false; // the session has the grant admin
let currentTab = "sql";

const t = (key) => texts[key] || key;

function say(text) { $("message").textContent = text || ""; }

// ApiError carries the server's code and message (already translated).
class ApiError extends Error { // status: the HTTP status
  constructor(status, code, message) { super(message); this.status = status; this.code = code; }
}

async function api(method, path, body) {
  const headers = { "Accept-Language": lang };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = "Bearer " + token;
  const resp = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), cache: "no-store", credentials: "omit" });
  const data = resp.status === 204 ? null : await resp.json().catch(() => null);
  if (!resp.ok) {
    const e = (data && data.error) || {};
    throw new ApiError(resp.status, e.code || "http_" + resp.status, e.message || t("web.error"));
  }
  return data;
}

// showSealed shows, while the instance is sealed, the link to the unseal
// page, or to the setup page for a new instance set up from the web.
async function showSealed() {
  const open = await fetch("/readyz", { cache: "no-store" }).then((r) => r.ok, () => true);
  const setup = await fetch("/v1/setup", { cache: "no-store" }).then((r) => (r.ok ? r.json() : {}), () => ({}));
  if (setup.needed) location.replace("setup.html"); // a new instance is set up first
  else if (!open) location.replace("unseal.html"); // a sealed one is opened first
  $("new").hidden = !setup.needed;
  $("sealed").hidden = open || Boolean(setup.needed);
}

async function loadTexts() {
  texts = await api("GET", "texts.json");
  document.documentElement.lang = texts["web.lang"] || "en";
  for (const el of document.querySelectorAll("[data-t]")) el.textContent = t(el.dataset.t);
  $("query").placeholder = t("web.placeholder");
}

// login uses the exchange; a browser without X25519 in WebCrypto falls back
// to the plain form, which the server refuses unless PCLITE_LOGIN_PLAINTEXT is on.
async function login(user, passphrase) {
  let body;
  try {
    const start = await api("POST", "/v1/login/start", {});
    body = { user, ...(await sealFor(start.public_key, start.id, LOGIN_INFO, user, passphrase)) };
  } catch (e) {
    if (e instanceof ApiError) throw e;
    say(t("web.no_exchange"));
    body = { user, passphrase };
  }
  token = (await api("POST", "/v1/login", body)).token;
}

function signedOut(text) {
  token = "";
  $("console").hidden = true;
  $("logout").hidden = true;
  $("login").hidden = false;
  $("who").textContent = "";
  $("result").replaceChildren();
  say(text);
}

async function showSession() {
  const s = await api("GET", "/v1/session");
  $("who").textContent = t("web.signed_in") + " " + s.user;
  $("login").hidden = true;
  $("logout").hidden = false;
  $("console").hidden = false;
  admin = !!s.admin;
  fillDatabases(s.databases);
  for (const b of document.querySelectorAll(".admin-only")) b.hidden = !s.admin;
  for (const b of document.querySelectorAll(".tables-only")) b.hidden = !s.create_tables;
  markMain(); // after .admin-only: the main database cannot be removed
  selectTab("sql");
  await showTables();
  await loadQueries();
  $("run").disabled = !s.sql || databases.length === 0;
  say(s.sql ? "" : t("web.no_sql"));
}

// fillDatabases puts the databases in the selector, keeping the selected one.
function fillDatabases(list, select = $("database").value) {
  databases = list || [];
  $("database").replaceChildren(...databases.map((d) => {
    const o = document.createElement("option");
    o.value = d.name;
    o.textContent = d.name;
    return o;
  }));
  if (databases.some((d) => d.name === select)) $("database").value = select;
  markMain();
}

// markMain shows, for the main database, that it is the manager of the
// instance (keys, users, settings) and keeps it from being removed.
function markMain() {
  const d = databases.find((x) => x.name === $("database").value);
  $("db-main-hint").hidden = !(d && d.default);
  $("db-remove").hidden = !admin || !d || d.default;
}

// removeDatabase takes the selected database out after its name is typed
// again (D48); its files are set aside on the server, never deleted.
async function removeDatabase() {
  const name = $("database").value;
  const typed = window.prompt(t("web.db_remove_prompt") + " " + name);
  if (typed === null) return;
  const res = await api("DELETE", "/v1/databases/" + encodeURIComponent(name), { confirm: typed.trim() });
  fillDatabases((await api("GET", "/v1/session")).databases, "");
  say(t("web.db_removed") + " " + res.set_aside);
  await databaseChanged();
}

// createDatabase creates a database at run time (administrators, D43) and
// selects it.
async function createDatabase() {
  const name = $("db-name").value.trim();
  await api("POST", "/v1/databases", { name });
  $("db-name").value = "";
  fillDatabases((await api("GET", "/v1/session")).databases, name);
  say(t("web.db_created") + " " + name);
  await databaseChanged();
}

// databaseChanged reloads what depends on the selected database.
async function databaseChanged() {
  markMain();
  $("result").replaceChildren();
  $("status").textContent = "";
  await showTables();
  await loadQueries();
  if (currentTab === "tables") await show("tables");
}

// showTables lists the tables of the selected database with what the
// user may do on each (read < write < delete, each includes the previous).
async function showTables() {
  const list = $("tables");
  list.replaceChildren();
  $("schema").hidden = true;
  if (!$("database").value) return;
  const res = await api("GET", dbPath() + "/tables");
  $("tables-none").hidden = (res.tables || []).length > 0;
  for (const table of res.tables || []) {
    const b = document.createElement("button");
    b.type = "button";
    const name = document.createElement("strong");
    name.textContent = table.name;
    const role = document.createElement("small");
    role.textContent = t("web.role." + table.role);
    b.append(name, document.createElement("br"), role);
    b.addEventListener("click", () => showSchema(table));
    const li = document.createElement("li");
    li.append(b);
    list.append(li);
  }
}

// showSchema shows the columns of a table: kind, blind index and whether
// the user holds the key; it also puts a first query in the editor.
function showSchema(table) {
  $("query").value = "SELECT * FROM " + table.name + " LIMIT 100";
  $("schema").hidden = false;
  $("schema-title").textContent = table.name + " — " + t("web.role." + table.role);
  const head = document.createElement("tr");
  for (const key of ["web.col_name", "web.col_kind", "web.col_index", "web.col_key", "web.col_link"]) {
    const th = document.createElement("th");
    th.textContent = t(key);
    head.append(th);
  }
  const rows = table.columns.map((c) => {
    const tr = document.createElement("tr");
    const cells = [c.name, t("web.kind_" + c.kind) + (c.auto_increment ? " (" + t("web.auto_increment") + ")" : ""),
      c.index ? t("web.yes") + " (" + c.index + ")" : (c.kind === "encrypted" ? t("web.no") : "—"),
      c.kind === "encrypted" ? (c.readable ? t("web.yes") : t("web.no")) : "—",
      c.references ? "→ " + c.references + " (" + t(c.kind === "encrypted" ? "web.type_blind_link" : "web.type_link") + ")" : "—"];
    for (const v of cells) {
      const td = document.createElement("td");
      td.textContent = v;
      tr.append(td);
    }
    if (c.kind === "encrypted") tr.className = c.readable ? "sealed-ok" : "sealed";
    return tr;
  });
  $("schema-cols").replaceChildren(head, ...rows);
}

// dbPath is the API prefix of the selected database.
const dbPath = () => "/v1/db/" + encodeURIComponent($("database").value);

// loadQueries lists the named queries the user may run in the selected
// database; administrators also get the form that saves the editor's SQL.
async function loadQueries() {
  const list = $("queries");
  list.replaceChildren();
  showNamed(null);
  if (!$("database").value) return;
  const res = await api("GET", dbPath() + "/queries");
  named = res.queries || [];
  queryAdmin = res.admin === true;
  $("save").hidden = !queryAdmin;
  if (named.length === 0) {
    const li = document.createElement("li");
    li.className = "hint";
    li.textContent = t("web.no_queries");
    list.append(li);
  }
  for (const q of named) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = q.name;
    b.title = q.description || "";
    b.addEventListener("click", () => showNamed(q));
    const li = document.createElement("li");
    li.append(b);
    list.append(li);
  }
}

// showNamed shows a named query with one field per parameter.
function showNamed(q) {
  current = q;
  $("named").hidden = !q;
  if (!q) return;
  $("named-title").textContent = q.name;
  $("named-desc").textContent = q.description || "";
  $("named-params").replaceChildren(...q.params.map((p) => {
    const input = document.createElement("input");
    input.dataset.param = p.name;
    const label = document.createElement("label");
    const span = document.createElement("span");
    span.textContent = ":" + p.name + (p.index ? " (" + p.index + ")" : "");
    label.append(span, " ", input);
    return label;
  }));
  $("named-delete").hidden = !queryAdmin;
  if (queryAdmin && q.sql) {
    $("query").value = q.sql;
    $("save-name").value = q.name;
    $("save-desc").value = q.description || "";
    $("save-index").value = q.params.filter((p) => p.index).map((p) => p.name + "=" + p.index).join(", ");
  }
}

async function runNamed() {
  if (!current) return;
  const params = {};
  for (const input of $("named-params").querySelectorAll("input")) params[input.dataset.param] = input.value;
  say("");
  $("status").textContent = "…";
  try {
    render(await api("POST", dbPath() + "/queries/" + encodeURIComponent(current.name) + "/run",
      { params, limit: Number($("limit").value) || 100 }));
  } catch (e) {
    $("status").textContent = "";
    handle(e);
  }
}

// saveNamed stores the editor's SQL as a named query (new or changed).
async function saveNamed() {
  const name = $("save-name").value.trim();
  const index = {};
  for (const pair of $("save-index").value.split(",")) {
    const [param, column] = pair.split("=").map((x) => x.trim());
    if (param && column) index[param] = column;
  }
  const body = { sql: $("query").value, description: $("save-desc").value, index };
  try {
    if (named.some((q) => q.name === name)) {
      await api("PUT", dbPath() + "/queries/" + encodeURIComponent(name), body);
    } else {
      await api("POST", dbPath() + "/queries", { name, ...body });
    }
    await loadQueries();
    say(t("web.saved"));
  } catch (e) {
    handle(e);
  }
}

async function deleteNamed() {
  if (!current || !window.confirm(t("web.confirm_delete"))) return;
  try {
    await api("DELETE", dbPath() + "/queries/" + encodeURIComponent(current.name));
    await loadQueries();
    say(t("web.deleted"));
  } catch (e) {
    handle(e);
  }
}

function cell(v) {
  const td = document.createElement("td");
  if (v === null) {
    td.textContent = "NULL";
    td.className = "null";
  } else if (typeof v === "object" && v.encrypted === true) {
    td.textContent = t("web.encrypted");
    td.className = "sealed";
  } else {
    td.textContent = typeof v === "object" ? JSON.stringify(v) : String(v);
  }
  return td;
}

function render(res) {
  const head = document.createElement("tr");
  for (const c of res.columns) {
    const th = document.createElement("th");
    th.textContent = c;
    head.append(th);
  }
  const rows = res.rows.map((r) => {
    const tr = document.createElement("tr");
    tr.append(...r.map(cell));
    return tr;
  });
  $("result").replaceChildren(head, ...rows);
  $("status").textContent = res.rows.length + " " + t("web.rows") + (res.truncated ? " — " + t("web.truncated") : "");
}

async function run() {
  const query = $("query").value.trim();
  if (!query) return;
  say("");
  $("status").textContent = "…";
  try {
    const db = encodeURIComponent($("database").value);
    render(await api("POST", "/v1/db/" + db + "/sql", { query, limit: Number($("limit").value) || 100 }));
  } catch (e) {
    $("status").textContent = "";
    handle(e);
  }
}

function handle(e) {
  if (e instanceof ApiError && e.code === "unauthorized" && token) { // the session ended; other 401s keep it
    signedOut(e.message);
    return;
  }
  if (e instanceof ApiError && e.code === "not_ready") showSealed().catch(() => {});
  say(e.message || t("web.error"));
}

$("login").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const pass = $("passphrase");
  try {
    await login($("user").value.trim(), pass.value);
    pass.value = "";
    await showSession();
  } catch (e) {
    pass.value = "";
    handle(e);
  }
});

$("logout").addEventListener("click", async () => {
  try { await api("POST", "/v1/logout"); } catch { /* the session may be gone already */ }
  signedOut("");
});

// selectTab shows one pane of the console.
function selectTab(tab) {
  currentTab = tab;
  $("dbbar").hidden = tab !== "sql" && tab !== "tables";
  for (const b of document.querySelectorAll("#tabs button")) b.setAttribute("aria-selected", String(b.dataset.tab === tab));
  for (const p of document.querySelectorAll(".pane")) p.hidden = p.id !== "pane-" + tab;
  show(tab).catch(handle);
}

for (const b of document.querySelectorAll("#tabs button")) b.addEventListener("click", () => selectTab(b.dataset.tab));
initAdmin({ api, t, say, handle, dbPath, refresh: () => showTables(), isAdmin: () => admin });

$("run").addEventListener("click", run);
$("database").addEventListener("change", () => databaseChanged().catch(handle));
$("db-create").addEventListener("click", () => createDatabase().catch(handle));
$("db-remove").addEventListener("click", () => removeDatabase().catch(handle));
$("named-run").addEventListener("click", runNamed);
$("named-delete").addEventListener("click", deleteNamed);
$("save-query").addEventListener("click", saveNamed);
$("query").addEventListener("keydown", (ev) => {
  if (ev.key === "Enter" && (ev.ctrlKey || ev.metaKey)) { ev.preventDefault(); run(); }
});

loadTexts().then(showSealed).catch(handle);

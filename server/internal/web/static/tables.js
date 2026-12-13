// Tables pane of the web console (ARCHITECTURE D35, D37, D38, D44): the
// tables of the selected database with their columns and links, the form of
// a new table, and the keys of each table (administrators). A column is
// plain text, encrypted, a link by id (a SQL foreign key to the row key of
// another table) or a blind link (the id sealed, searchable by its blind
// index). The server checks everything again. Every value is written as text.

let ctx; // { api, t, say, handle, dbPath, refresh, isAdmin }
let tables = []; // tables of the selected database, for the link targets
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

// ---- tables of the database ----------------------------------------------

async function loadTables() {
  const res = await ctx.api("GET", ctx.dbPath() + "/tables" + (ctx.isAdmin() ? "?all=1" : ""));
  tables = res.tables || [];
  const list = $("tb-list");
  list.replaceChildren();
  $("tb-empty").hidden = tables.length > 0;
  for (const tb of tables) list.append(tableCard(tb));
  refreshTargets();
}

function kindOf(c) {
  if (c.kind === "row_key") return ctx.t("web.kind_row_key") + (c.auto_increment ? " · " + ctx.t("web.auto_increment") : "");
  if (c.references) return ctx.t(c.kind === "encrypted" ? "web.type_blind_link" : "web.type_link");
  return ctx.t("web.kind_" + c.kind);
}

function tableCard(tb) {
  const card = el("article", undefined, "table-card");
  const head = el("header");
  head.append(el("h3", tb.name));
  if (tb.role) head.append(el("span", ctx.t("web.role." + tb.role), "badge"));
  if (tb.columns.some((c) => c.table_key)) head.append(el("span", ctx.t("web.badge_table_key"), "badge"));
  card.append(head);
  const grid = el("table");
  grid.append(row([ctx.t("web.col_name"), ctx.t("web.col_kind"), ctx.t("web.col_index"), ctx.t("web.col_link")], true));
  for (const c of tb.columns) {
    const tr = row([c.name, kindOf(c), c.index || "—", c.references ? "→ " + c.references : "—"]);
    tr.className = "kind-" + (c.references ? "link" : c.kind);
    grid.append(tr);
  }
  card.append(grid);
  return card;
}

// ---- new table ------------------------------------------------------------

const TYPES = ["plain", "encrypted", "link", "blind_link"];

function select(options, value) {
  const s = el("select");
  for (const [v, label] of options) {
    const o = el("option", label);
    o.value = v;
    s.append(o);
  }
  s.value = value;
  return s;
}

function targetOptions() {
  return [["", ctx.t("web.link_choose")], ...tables.map((tb) => [tb.name, tb.name]), ...pendingSelf()];
}

// pendingSelf lets a column point to the table being created (a tree).
function pendingSelf() {
  const name = $("nt-name").value.trim();
  return name && !tables.some((tb) => tb.name === name) ? [[name, name + " " + ctx.t("web.link_self")]] : [];
}

function columnRow(name = "", type = "plain") {
  const n = el("input");
  n.value = name;
  n.placeholder = ctx.t("web.col_placeholder");
  const kind = select(TYPES.map((v) => [v, ctx.t("web.type_" + v)]), type);
  const target = select(targetOptions(), "");
  const search = el("input");
  search.type = "checkbox";
  const searchLabel = el("label", undefined, "inline");
  searchLabel.append(search, el("span", ctx.t("web.searchable")));
  const del = el("button", "×", "secondary");
  del.type = "button";
  del.title = ctx.t("web.remove_column");
  const sync = () => syncColumn(kind, target, search);
  kind.addEventListener("change", sync);
  sync();
  const tr = row([n, kind, target, searchLabel, del]);
  tr.className = "col-row";
  tr.lastChild.className = "actions";
  del.addEventListener("click", () => tr.remove());
  tr.target = target;
  tr.read = () => readColumn(n, kind, target, search);
  return tr;
}

// syncColumn enables what the type of a column allows: a link target for
// links, a blind index for sealed values (on by default for a blind link).
function syncColumn(kind, target, search) {
  const sealed = kind.value === "encrypted" || kind.value === "blind_link";
  const linked = kind.value === "link" || kind.value === "blind_link";
  target.disabled = !linked;
  if (!linked) target.value = "";
  search.disabled = !sealed;
  if (!sealed) search.checked = false;
  if (kind.value === "blind_link" && !kind.dataset.was) search.checked = true;
  kind.dataset.was = kind.value === "blind_link" ? "1" : "";
}

function readColumn(n, kind, target, search) {
  const c = { name: n.value.trim() };
  if (kind.value === "encrypted" || kind.value === "blind_link") c.encrypted = true;
  if (target.value) c.references = target.value;
  if (search.checked && c.name) c.index = c.name + "_idx";
  return c;
}

// refreshTargets keeps the link targets of every row up to date.
function refreshTargets() {
  for (const tr of $("nt-columns").querySelectorAll("tr.col-row")) {
    const keep = tr.target.value;
    const fresh = select(targetOptions(), "");
    tr.target.replaceChildren(...fresh.children);
    tr.target.value = [...tr.target.options].some((o) => o.value === keep) ? keep : "";
  }
}

function resetTableForm() {
  $("nt-name").value = "";
  $("nt-key").value = "id";
  $("nt-auto").checked = false;
  $("nt-tablekey").checked = false;
  $("nt-columns").replaceChildren(row([ctx.t("web.col_name"), ctx.t("web.col_kind"), ctx.t("web.col_link"), ctx.t("web.col_index"), ""], true),
    columnRow("", "plain"));
}

async function createTable() {
  const columns = [...$("nt-columns").querySelectorAll("tr.col-row")].map((tr) => tr.read()).filter((c) => c.name);
  const name = $("nt-name").value.trim();
  const body = { name, row_key: $("nt-key").value.trim(), auto_increment: $("nt-auto").checked, table_key: $("nt-tablekey").checked, columns };
  await ctx.api("POST", ctx.dbPath() + "/tables", body);
  ctx.say(ctx.t("web.table_created") + " " + name);
  resetTableForm();
  await loadTables();
  if (ctx.isAdmin()) await loadKeys();
  await ctx.refresh();
}

// ---- table keys (D38) -----------------------------------------------------

// loadKeys lists the tables of the database that have encrypted columns,
// with their key operations (administrators only).
async function loadKeys() {
  const list = $("keys-list");
  const sealed = tables.filter((x) => x.columns.some((c) => c.kind === "encrypted"));
  list.replaceChildren(row([ctx.t("web.table_name"), ctx.t("web.keys_state"), ""], true));
  $("keys-empty").hidden = sealed.length > 0;
  for (const tb of sealed) list.append(keyRow(tb.name));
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

export function initTables(context) {
  ctx = context;
  $("nt-add").addEventListener("click", () => $("nt-columns").append(columnRow()));
  $("nt-create").addEventListener("click", () => createTable().catch(ctx.handle));
  $("nt-name").addEventListener("input", refreshTargets);
}

// showTables loads the pane for the selected database.
export async function showTablesPane() {
  resetTableForm();
  await loadTables();
  if (!$("keys-section").hidden) await loadKeys(); // administrators only
}

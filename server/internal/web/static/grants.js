// Grants grid of the web console (ARCHITECTURE D36, D37, D45): every
// database with its tables, a role per table and the encrypted columns that
// may be opened. Used by the user form and the group (role) form. Grants
// keys are "<table>" in the main database and "<db>.<table>" in the others.

let ctx; // { api, t }

export function initGrants(context) { ctx = context; }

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

// loadDatabases returns every database with all its tables.
export async function loadDatabases() {
  const res = await ctx.api("GET", "/v1/databases");
  return Promise.all(res.databases.map(async (d) => {
    const t = await ctx.api("GET", "/v1/db/" + encodeURIComponent(d.name) + "/tables?all=1");
    return { name: d.name, main: d.default, tables: t.tables };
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
    const box = el("input");
    box.type = "checkbox";
    box.value = value;
    l.append(box, " " + label);
    span.append(l);
  }
  if (!items.length) span.textContent = "—";
  return span;
}

function roleSelect(grant) {
  const sel = el("select");
  sel.dataset.grant = grant;
  for (const r of ["", "read", "write", "delete"]) {
    const o = el("option", r ? ctx.t("web.role." + r) : "—");
    o.value = r;
    sel.append(o);
  }
  return sel;
}

// buildGrid fills container with one block per database.
export function buildGrid(container, dbs) {
  container.replaceChildren();
  for (const d of dbs) {
    const block = el("details", undefined, "db-grants");
    block.open = true;
    const sum = el("summary", d.name);
    if (d.main) sum.append(" ", el("span", ctx.t("web.db_main_badge"), "badge"));
    block.append(sum);
    if (!d.tables.length) {
      block.append(el("p", ctx.t("web.no_tables"), "hint"));
    } else {
      const table = el("table");
      table.append(row([ctx.t("web.table_name"), ctx.t("web.roles"), ctx.t("web.decrypt")], true));
      for (const tb of d.tables) table.append(row([tb.name, roleSelect(tb.grant), decryptBoxes(tb)]));
      block.append(table);
    }
    container.append(block);
  }
}

// readGrid returns the table roles and the encrypted columns checked; a
// whole table when all of its columns are checked.
export function readGrid(container) {
  const tables = {};
  for (const sel of container.querySelectorAll("select")) if (sel.value) tables[sel.dataset.grant] = sel.value;
  const decrypt = [];
  for (const span of container.querySelectorAll("span.decrypt")) {
    const boxes = [...span.querySelectorAll("input")];
    const on = boxes.filter((b) => b.checked).map((b) => b.value);
    if (boxes.length > 1 && on.length === boxes.length) decrypt.push(span.dataset.grant); else decrypt.push(...on);
  }
  return { tables, decrypt };
}

// fillGrid shows existing grants; clearGrid empties the form.
export function fillGrid(container, tables, decrypt) {
  for (const sel of container.querySelectorAll("select")) sel.value = tables[sel.dataset.grant] || "";
  for (const span of container.querySelectorAll("span.decrypt")) {
    const whole = decrypt.includes(span.dataset.grant);
    for (const box of span.querySelectorAll("input")) box.checked = whole || decrypt.includes(box.value);
  }
}

export function clearGrid(container) { fillGrid(container, {}, []); }

// summary describes grants in one line: "table: role; db.table: role".
export function summary(tables) {
  return Object.entries(tables).map(([k, v]) => k + ": " + ctx.t("web.role." + v)).join("; ") || "—";
}

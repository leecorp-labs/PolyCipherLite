// Groups pane of the web console (ARCHITECTURE D45): a group (a role on the
// server) bundles tables of any database with their role, the encrypted
// columns its members may open, the SQL console and named queries. Users
// are linked to groups in the user form; a change reaches the members at
// once, and columns they can no longer open get new keys. Every value is
// written as text.

import { buildGrid, readGrid, fillGrid, clearGrid, summary } from "./grants.js";

let ctx; // { api, t, say, handle }
let reload; // reloads the users pane after a change
let rotatedText;
let editing = null;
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

// showGroups lists the groups and prepares their form over every database.
export async function showGroups(dbs, roles) {
  buildGrid($("rl-grid"), dbs);
  const list = $("rl-list");
  list.replaceChildren(row([ctx.t("web.group_name"), ctx.t("web.group_desc"), ctx.t("web.roles"), ctx.t("web.group_members"), ""], true));
  $("rl-empty").hidden = roles.length > 0;
  for (const r of roles) list.append(groupRow(r));
  resetForm();
}

function groupRow(r) {
  const actions = el("span");
  const edit = el("button", ctx.t("web.edit"), "secondary");
  edit.type = "button";
  edit.addEventListener("click", () => editGroup(r));
  const del = el("button", ctx.t("web.group_delete"), "danger");
  del.type = "button";
  del.addEventListener("click", () => deleteGroup(r).catch(ctx.handle));
  actions.append(edit, del);
  const extra = [r.sql && "SQL", r.decrypt.length && ctx.t("web.decrypt") + ": " + r.decrypt.join(" ")].filter(Boolean).join(", ");
  const tr = row([r.name, r.description || "—", summary(r.tables) + (extra ? " · " + extra : ""), r.members.join(", ") || "—", actions]);
  tr.lastChild.className = "actions";
  return tr;
}

function editGroup(r) {
  editing = r.name;
  $("rl-name").value = r.name;
  $("rl-name").disabled = true;
  $("rl-desc").value = r.description || "";
  fillGrid($("rl-grid"), r.tables, r.decrypt);
  $("rl-sql").checked = !!r.sql;
  $("rl-queries").value = r.queries.join(", ");
  $("rl-title").textContent = ctx.t("web.group_edit") + ": " + r.name;
  $("rl-cancel").hidden = false;
  $("rl-title").scrollIntoView();
}

function resetForm() {
  editing = null;
  $("rl-name").value = "";
  $("rl-name").disabled = false;
  $("rl-desc").value = "";
  clearGrid($("rl-grid"));
  $("rl-sql").checked = false;
  $("rl-queries").value = "";
  $("rl-title").textContent = ctx.t("web.group_new");
  $("rl-cancel").hidden = true;
}

async function saveGroup() {
  const name = editing || $("rl-name").value.trim();
  const { tables, decrypt } = readGrid($("rl-grid"));
  const queries = $("rl-queries").value.split(",").map((q) => q.trim()).filter(Boolean);
  const res = await ctx.api("PUT", "/v1/roles/" + encodeURIComponent(name),
    { description: $("rl-desc").value.trim(), tables, decrypt, sql: $("rl-sql").checked, queries });
  ctx.say(rotatedText(res));
  await reload();
}

async function deleteGroup(r) {
  if (!window.confirm(ctx.t("web.group_confirm_delete") + " " + r.name)) return;
  const res = await ctx.api("DELETE", "/v1/roles/" + encodeURIComponent(r.name));
  ctx.say(rotatedText(res));
  await reload();
}

export function initGroups(context, reloadUsers, rotated) {
  ctx = context;
  reload = reloadUsers;
  rotatedText = rotated;
  $("rl-save").addEventListener("click", () => saveGroup().catch(ctx.handle));
  $("rl-cancel").addEventListener("click", resetForm);
}

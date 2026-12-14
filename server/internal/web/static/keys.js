// API keys pane of the web console (ARCHITECTURE D47): every user creates
// keys for their programs, with their own grants, and revokes them; an
// administrator also lists and revokes everyone's. The token appears once,
// right after it is created. Every value is written as text.

let ctx; // { api, t, say, handle, isAdmin }
const $ = (id) => document.getElementById(id);

function cell(text) {
  const td = document.createElement("td");
  td.textContent = text;
  return td;
}

function head(keys) {
  const tr = document.createElement("tr");
  for (const k of keys) {
    const th = document.createElement("th");
    th.textContent = ctx.t(k);
    tr.append(th);
  }
  return tr;
}

function date(v) { return v ? v.slice(0, 10) : ctx.t("web.key_never"); }

export async function loadKeys() {
  const all = ctx.isAdmin() && $("ak-all").checked;
  const res = await ctx.api("GET", "/v1/api-keys" + (all ? "?all=1" : ""));
  const list = $("ak-list");
  list.replaceChildren(head(["web.key_name", "web.key_owner", "web.key_created", "web.key_expires", "web.key_state", ""]));
  $("ak-empty").hidden = res.keys.length > 0;
  for (const k of res.keys) {
    const tr = document.createElement("tr");
    tr.append(cell(k.name), cell(k.owner), cell(date(k.created)), cell(date(k.expires)), cell(ctx.t("web.key_state_" + k.state)));
    const td = document.createElement("td");
    td.className = "actions";
    if (k.state === "active") {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "danger";
      b.textContent = ctx.t("web.key_revoke");
      b.addEventListener("click", () => revoke(k).catch(ctx.handle));
      td.append(b);
    }
    tr.append(td);
    list.append(tr);
  }
}

async function create() {
  const res = await ctx.api("POST", "/v1/api-keys", { name: $("ak-name").value.trim(), expires_days: Number($("ak-days").value) });
  $("ak-token").value = res.token;
  $("ak-new").hidden = false;
  $("ak-name").value = "";
  ctx.say(ctx.t("web.key_created"));
  await loadKeys();
}

async function revoke(k) {
  if (!window.confirm(ctx.t("web.key_revoke_confirm") + " " + k.name)) return;
  await ctx.api("DELETE", "/v1/api-keys/" + encodeURIComponent(k.id));
  ctx.say(ctx.t("web.key_revoked"));
  await loadKeys();
}

async function copyToken() {
  await navigator.clipboard.writeText($("ak-token").value);
  ctx.say(ctx.t("web.key_copied"));
}

export function initKeys(context) {
  ctx = context;
  $("ak-create").addEventListener("click", () => create().catch(ctx.handle));
  $("ak-copy").addEventListener("click", () => copyToken().catch(ctx.handle));
  $("ak-done").addEventListener("click", () => { $("ak-token").value = ""; $("ak-new").hidden = true; });
  $("ak-all").addEventListener("change", () => loadKeys().catch(ctx.handle));
}

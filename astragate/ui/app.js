"use strict";
/* All text goes in through text nodes, never as HTML, so nothing an agent sends can run here. */
const NS = "http://www.w3.org/2000/svg", root = document.getElementById("app");
let me = null, timer = null;

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value" || k === "checked") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat(9).filter(x => x != null && x !== false).map(x => x instanceof Node ? x : String(x)));
  return el;
}
function s(tag, attrs, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  el.append(...kids);
  return el;
}
async function api(path, method = "GET", body, quiet) {
  const headers = {};
  if (me) headers["x-csrf"] = me.csrf;
  if (body !== undefined) headers["content-type"] = "application/json";
  if (quiet) headers["x-background"] = "1";
  let r;
  try { r = await fetch("/api/" + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) }); }
  catch { throw new Error("Can't reach the server. Check your connection."); }
  const d = await r.json().catch(() => ({}));
  if (!r.ok) {
    const e = new Error(d.error?.message || "Something went wrong.");
    e.code = d.error?.code;
    if (e.code === "signed_out" && me) { me = null; signIn("You were signed out. Please sign in again."); }
    throw e;
  }
  return d;
}
function toast(t) {
  const el = document.getElementById("toast");
  el.textContent = t; el.classList.add("show");
  clearTimeout(toast.t); toast.t = setTimeout(() => el.classList.remove("show"), 3500);
}
const run = f => async ev => { const b = ev?.currentTarget; if (b) b.disabled = true; try { await f(ev); } catch (e) { toast(e.message); } finally { if (b) b.disabled = false; } };
const can = r => ({ auditor: 0, approver: 1, admin: 2, owner: 3 })[me.role] >= ({ approver: 1, admin: 2, owner: 3 })[r];
const when = t => t ? new Date(t * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "Never";
const btn = (t, f, c = "") => h("button", { type: "button", class: "btn " + c, onclick: run(f) }, t);
const field = (t, input, hint) => h("label", {}, t, hint && h("span", { class: "hint" }, hint), input);
const check = (t, on, extra = {}) => { const i = h("input", { type: "checkbox", checked: !!on, ...extra }); return [i, h("label", { class: "check" }, i, t)]; };
const pick = (opts, val) => { const e = h("select", {}, opts.map(([v, t]) => h("option", { value: v }, t))); if (val != null) e.value = val; return e; };
const SIG = { allowed: ["go", "Allowed"], blocked: ["stop", "Blocked"], waiting: ["wait", "Waiting"], active: ["go", "Active"], suspended: ["stop", "Stopped"], quarantined: ["stop", "Locked out"],
  allow: ["go", "Allow"], ask: ["wait", "Ask a person"], block: ["stop", "Block"], pending: ["wait", "Waiting"], approved: ["go", "Approved"], used: ["go", "Approved and used"], denied: ["stop", "Denied"], expired: ["", "Ran out of time"],
  critical: ["stop", "Critical"], high: ["stop", "High"], info: ["", "Info"] };
const sig = k => h("span", { class: "sig " + (SIG[k]?.[0] ?? "") }, SIG[k]?.[1] ?? k);
const table = (cols, rows) => h("div", { class: "sheet scroll" }, h("table", {}, h("thead", {}, h("tr", {}, cols.map(c => h("th", {}, c)))), h("tbody", {}, rows)));
const empty = (title, text, ...b) => h("div", { class: "sheet empty" }, h("h2", {}, title), h("p", {}, text), b);

function modal(title, body, { save, label = "Save", close = "Cancel", done } = {}) {
  const err = h("p", { class: "err", role: "alert" });
  const d = h("dialog", { "aria-label": title });
  const f = h("form", { onsubmit: async e => {
    e.preventDefault(); err.textContent = "";
    const b = f.querySelector(".main"); b.disabled = true;
    try { await save(); d.close(); } catch (x) { err.textContent = x.message; } finally { b.disabled = false; }
  } }, h("h2", {}, title), body, err, h("div", { class: "row" }, save && h("button", { class: "btn main" }, label), h("button", { type: "button", class: "btn", onclick: () => d.close() }, close)));
  d.append(f); d.addEventListener("close", () => { d.remove(); done?.(); });
  document.body.append(d); d.showModal();
  return d;
}
const sure = (title, text, label, f) => modal(title, h("p", {}, text), { label, save: async () => { await f(); await render(); } });
function showOnce(title, text, value, done) {
  modal(title, [h("p", {}, text), h("div", { class: "secret mono" }, value), h("div", { class: "row" }, btn("Copy", async () => { await navigator.clipboard.writeText(value); toast("Copied"); })), h("p", {})], { close: "Done", done });
}

/* ---------- signing in ---------- */
function door(title, ...form) {
  clearInterval(timer);
  const art = s("svg", { viewBox: "0 0 380 150", "aria-hidden": "true" });
  const lane = (y, c, x) => art.append(s("path", { d: `M0 ${y}H${x}`, stroke: c, "stroke-width": 10 }), s("circle", { cx: x, cy: y, r: 11, fill: c }));
  lane(25, "#4fc08d", 360); lane(75, "#e5a823", 196); lane(125, "#e5626a", 196);
  art.append(s("path", { d: "M220 0V150", stroke: "#e4efed", "stroke-width": 6 }));
  root.replaceChildren(h("div", { class: "door" }, h("div", { class: "panel" }, h("div", { class: "brand" }, "AstraGate"), art, h("h1", {}, title)), form));
  root.querySelector("input")?.focus();
}
function signIn(msg = "") {
  const email = h("input", { type: "email", autocomplete: "username", required: true }), pw = h("input", { type: "password", autocomplete: "current-password", required: true });
  const code = h("input", { inputmode: "numeric", autocomplete: "one-time-code", maxlength: 7 }), codeRow = field("Code from your authenticator app", code), err = h("p", { class: "err", role: "alert" }, msg);
  codeRow.hidden = true; codeRow.style.display = "none";
  door("Every agent goes through the gate.", h("form", { onsubmit: async e => {
    e.preventDefault(); err.textContent = "";
    try { await api("login", "POST", { email: email.value, password: pw.value, code: code.value }); await start(); }
    catch (x) { if (x.code === "code_needed") { codeRow.style.display = ""; code.focus(); } err.textContent = x.message; }
  } }, h("h2", {}, "Sign in"), field("Email", email), field("Password", pw), codeRow, err, h("div", { class: "row" }, h("button", { class: "btn main" }, "Sign in"),
    h("button", { type: "button", class: "btn", onclick: () => { if (!email.value) { err.textContent = "Enter your work email first."; email.focus(); } else location.href = "/api/sso/start?email=" + encodeURIComponent(email.value); } }, "Use company account"))));
}
function setup() {
  const f = Object.fromEntries(["token", "company", "name", "email", "password"].map(k => [k, h("input", { required: true, type: k === "password" ? "password" : k === "email" ? "email" : "text", autocomplete: k === "password" ? "new-password" : "off" })]));
  const err = h("p", { class: "err", role: "alert" });
  door("Set up your gate.", h("form", { onsubmit: async e => {
    e.preventDefault(); err.textContent = "";
    try { await api("setup", "POST", Object.fromEntries(Object.entries(f).map(([k, v]) => [k, v.value]))); location.hash = "#overview"; await start(); } catch (x) { err.textContent = x.message; }
  } }, h("h2", {}, "Create the owner account"), field("Setup code", f.token, "It was printed where the server was started."), field("Company", f.company), field("Your name", f.name), field("Email", f.email), field("Password", f.password, "At least 12 characters."), err, h("button", { class: "btn main" }, "Create account")));
}
function passwordForm(done) {
  const a = h("input", { type: "password", autocomplete: "current-password", required: true }), b = h("input", { type: "password", autocomplete: "new-password", required: true });
  return { body: [field("Current password", a), field("New password", b, "At least 12 characters.")], save: async () => { await api("me/password", "POST", { current: a.value, new: b.value }); toast("Password changed"); await done?.(); } };
}
async function mfaForm(done) {
  const m = await api("me/mfa/start", "POST", {}), c = h("input", { inputmode: "numeric", autocomplete: "one-time-code", required: true, maxlength: 7 }), pw = h("input", { type: "password", autocomplete: "current-password", required: true });
  return { body: [h("p", {}, "In your authenticator app, add an account with this key, then enter the code it shows."), h("div", { class: "secret mono" }, m.secret.match(/.{4}/g).join(" ")), h("p", {}, h("a", { href: m.uri }, "Open in an authenticator on this device")), field("6-digit code", c), me.has_password && field("Your password", pw)],
    save: async () => { await api("me/mfa/confirm", "POST", { code: c.value, password: pw.value }); toast("Two-step sign-in is on"); await done?.(); } };
}
async function forced(kind) {
  const f = kind === "password" ? passwordForm(start) : await mfaForm(start), err = h("p", { class: "err", role: "alert" });
  door("Secure your account.", h("form", { onsubmit: async e => { e.preventDefault(); try { await f.save(); } catch (x) { err.textContent = x.message; } } },
    h("h2", {}, kind === "password" ? "Choose your own password" : "Turn on two-step sign-in"), f.body, err, h("button", { class: "btn main" }, "Continue")));
}

/* ---------- pages ---------- */
const pages = {
  overview: ["Overview", async () => {
    const o = await api("overview", "GET", undefined, true), n = o.day, out = [];
    out.push(head("Overview", "What agents did in the last 24 hours."));
    const steps = [["Add an agent", "agents", Object.keys(o.agents).length], ["Connect a system", "connections", o.counts.connections], ["Write a rule", "rules", o.counts.rules], ["Plant a trap", "traps", o.counts.traps]];
    if (steps.some(x => !x[2]) && can("admin")) out.push(h("div", { class: "sheet pad" }, h("h2", {}, "Finish setting up"), h("p", { class: "soft" }, "Until a rule allows something, every request is blocked."),
      h("div", { class: "row" }, steps.map(([t, p, d]) => d ? h("span", { class: "sig go" }, t) : h("a", { class: "btn", href: "#" + p }, t)))));
    const W = 960, H = 220, mid = 128, max = Math.max(4, ...Array.from({ length: 24 }, (_, i) => Math.max(sum(o.chart, i, ["allowed"]), sum(o.chart, i, ["blocked", "waiting"]))));
    const g = s("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img", "aria-label": `${n.allowed || 0} allowed, ${n.waiting || 0} waiting, ${n.blocked || 0} blocked` });
    for (let i = 0; i < 24; i++) {
      const x = W - (i + 1) * 40 + 5, up = sum(o.chart, i, ["allowed"]) / max * 120, w = sum(o.chart, i, ["waiting"]) / max * 86, b = sum(o.chart, i, ["blocked"]) / max * 86;
      g.append(s("rect", { x, y: mid - 3 - up, width: 30, height: up, fill: "#17724a" }), s("rect", { x, y: mid + 3, width: 30, height: w, fill: "#d48a06" }), s("rect", { x, y: mid + 3 + w, width: 30, height: b, fill: "#b3202a" }));
    }
    g.append(s("rect", { x: 0, y: mid - 2, width: W, height: 4, fill: "#103b3a" }));
    out.push(h("div", { class: "gate" }, h("div", { class: "legend" }, ["allowed", "waiting", "blocked"].map(k => h("span", {}, h("strong", {}, (n[k] || 0).toLocaleString()), sig(k)))), g,
      h("div", { class: "row soft" }, h("span", {}, "24 hours ago"), h("span", { class: "push" }, "Now"))));
    out.push(h("div", { class: "two" }, h("div", { class: "sheet pad" }, h("h2", {}, "New alerts"), o.alerts.length ? h("ul", { class: "list" }, o.alerts.map(alertLine)) : h("p", { class: "soft" }, "No new alerts."), o.alert_count > 6 && h("a", { href: "#alerts" }, `See all ${o.alert_count}`)),
      h("div", { class: "sheet pad" }, h("h2", {}, "Agents"), Object.keys(o.agents).length ? h("ul", { class: "list" }, Object.entries(o.agents).map(([k, v]) => h("li", {}, sig(k), " " + v))) : h("p", { class: "soft" }, "No agents yet."), o.pending > 0 && h("a", { class: "btn main", href: "#approvals" }, `Review ${o.pending} waiting request${o.pending > 1 ? "s" : ""}`))));
    return out;
  }],
  approvals: ["Approvals", async () => {
    const l = await api("approvals", "GET", undefined, true), open = l.filter(x => x.status === "pending"), rest = l.filter(x => x.status !== "pending"), out = [head("Approvals", "Agents wait here until a person says yes. A yes covers one use of exactly this request.")];
    out.push(open.length ? h("div", { class: "sheet" }, open.map(a => h("div", { class: "ask" }, h("h2", {}, `${a.agent} wants to use ${a.connection}`), h("p", {}, h("code", {}, a.action)),
      h("p", { class: "soft" }, `Rule: ${a.rule_name}. Asked ${when(a.created)}, runs out ${when(a.expires)}.` + (a.needed > 1 ? ` Needs ${a.needed} people, ${a.approved_by.length} so far.` : "")),
      a.found.length > 0 && h("p", {}, h("span", { class: "sig wait" }, "Contains " + a.found.map(x => me.detectors[x].toLowerCase()).join(", "))),
      a.cut && h("p", { class: "err" }, "The request is too long to show in full. Only the first part is below."), a.preview && h("pre", {}, a.preview),
      can("approver") && h("div", { class: "row" }, btn("Approve", async () => { const r = await api("approvals/" + a.id, "POST", { approve: true }); toast(r.status === "approved" ? "Approved" : "Approved. Another person must approve too."); await render(); }, "yes"), btn("Deny", () => {
        const t = h("textarea", { rows: 2, maxlength: 500 }); modal("Deny this request?", field("Reason", t, "Optional. It is kept in the activity log."), { label: "Deny", save: async () => { await api("approvals/" + a.id, "POST", { approve: false, note: t.value }); toast("Denied"); await render(); } });
      }, "no")))) ) : empty("Nothing is waiting", "Requests appear here when a rule says to ask a person."));
    if (rest.length) out.push(h("h2", {}, "Earlier"), table(["Request", "Agent", "Result", "Decided"], rest.map(a => h("tr", {}, h("td", { class: "wide" }, h("code", {}, a.action), h("div", { class: "soft" }, a.connection)), h("td", {}, a.agent), h("td", {}, sig(a.status), h("div", { class: "soft" }, a.approved_by.join(", ") || a.note || "")), h("td", {}, a.decided ? when(a.decided) : "")))));
    return out;
  }],
  agents: ["Agents", async () => {
    const l = await api("agents");
    const edit = a => { const n = h("input", { value: a?.name || "", required: true, maxlength: 100 }), t = h("input", { value: (a?.tags || []).join(", ") }), r = h("input", { type: "number", min: 1, max: 100000, value: a?.rate || 120 });
      modal(a ? "Edit agent" : "Add an agent", [field("Name", n), field("Tags", t, "Optional, separated by commas. Rules can apply to a whole tag."), field("Requests allowed per minute", r)], { label: a ? "Save" : "Add agent", save: async () => {
        const b = { name: n.value, tags: t.value.split(",").map(x => x.trim()).filter(Boolean), rate: +r.value };
        if (a) await api("agents/" + a.id, "PUT", b); else { const k = await api("agents", "POST", b); setTimeout(() => keyBox(k.key), 50); } await render(); } }); };
    const keyBox = k => showOnce("Agent key", "Copy it now. It won't be shown again. Give the agent this key instead of any real password.", k);
    const add = can("admin") && btn("Add an agent", () => edit(), "main");
    return [head("Agents", "Each AI agent gets its own key, so you can see and stop it on its own.", add), l.length ? table(["Agent", "Status", "Tags", "Limit", "Last seen", ""], l.map(a => h("tr", {}, h("td", {}, a.name), h("td", {}, sig(a.status), h("div", { class: "soft" }, a.status_reason)), h("td", {}, a.tags.join(", ")), h("td", {}, a.rate + " a minute"), h("td", {}, when(a.last_seen)),
      h("td", { class: "act" }, h("div", { class: "row" }, a.status === "active" ? can("approver") && btn("Stop", async () => { await api(`agents/${a.id}/status`, "POST", { status: "suspended" }); toast("Stopped " + a.name); await render(); }, "small no") : can("admin") && btn("Turn on", () => sure("Turn this agent back on?", (a.status_reason || "") + " Check what happened in Activity first.", "Turn on", () => api(`agents/${a.id}/status`, "POST", { status: "active" })), "small yes"),
        can("admin") && [btn("Edit", () => edit(a), "small"), btn("New key", () => modal("Make a new key?", h("p", {}, "The old key stops working right away."), { label: "Make new key", save: async () => { const k = await api(`agents/${a.id}/key`, "POST", {}); setTimeout(() => keyBox(k.key), 50); } }), "small"), btn("Remove", () => sure("Remove " + a.name + "?", "Its key stops working. Its past activity stays in the log.", "Remove", () => api("agents/" + a.id, "DELETE")), "small")])))))
      : empty("No agents yet", "Add one for each AI agent or automation you run.", can("admin") && btn("Add an agent", () => edit(), "main"))];
  }],
  connections: ["Connections", async () => {
    const l = await api("connections"), K = { http: "Web API", mcp: "MCP server", custom: "Inside your own app" };
    const edit = c => {
      const n = h("input", { value: c?.name || "", required: true, placeholder: "crm" }), k = pick(Object.entries(K), c?.kind || "http"), u = h("input", { value: c?.base_url || "", placeholder: "https://api.example.com" }), hd = h("input", { value: c?.auth_header || "Authorization" }), sec = h("input", { type: "password", autocomplete: "off", placeholder: c?.has_secret ? "Saved. Leave empty to keep it." : "Bearer …" });
      const to = h("input", { type: "number", min: 1, max: 300, value: c?.timeout || 30 }), [pv, pvl] = check("This system is on our private network", c?.allow_private), [en, enl] = check("Turned on", c?.enabled ?? true), red = Object.entries(me.detectors).map(([id, t]) => [id, ...check(t, c?.redact.includes(id))]);
      const net = h("div", {}, field("Address", u), h("div", { class: "cols" }, field("Credential header", hd), field("Credential", sec)), h("p", { class: "soft" }, "AstraGate adds the credential itself. Agents never see it."), me.private_ok && pvl, h("fieldset", {}, h("legend", {}, "Hide from agents in answers"), h("div", { class: "cols" }, red.map(r => r[2]))), field("Give up after (seconds)", to));
      const sync = () => { net.style.display = k.value === "custom" ? "none" : ""; }; k.addEventListener("change", sync); sync();
      modal(c ? "Edit connection" : "Connect a system", [field("Short name", n, "Small letters, numbers and dashes. Agents use it in the address."), field("Type", k), net, enl], { label: c ? "Save" : "Connect", save: async () => {
        const b = { name: n.value, kind: k.value, base_url: u.value, auth_header: hd.value, secret: sec.value || null, allow_private: pv.checked, redact: red.filter(r => r[1].checked).map(r => r[0]), timeout: +to.value, enabled: en.checked };
        await (c ? api("connections/" + c.id, "PUT", b) : api("connections", "POST", b)); toast("Saved"); await render(); } });
    };
    const use = c => { const base = me.public_url || location.origin; modal("How agents use " + c.name, [
      c.kind === "http" && [h("p", {}, "Point the agent at this address instead of the real one, with its AstraGate key:"), h("pre", {}, `curl ${base}/gw/${c.name}/your/path \\\n  -H "Authorization: Bearer AGENT_KEY"`)],
      c.kind === "mcp" && [h("p", {}, "Add this MCP server to the agent, and remove the real one:"), h("pre", {}, JSON.stringify({ mcpServers: { [c.name]: { type: "http", url: `${base}/mcp/${c.name}`, headers: { Authorization: "Bearer AGENT_KEY" } } } }, null, 2))],
      c.kind === "custom" && [h("p", {}, "Ask before each action, and only go on when the answer is 200. Your app must obey the answer, because AstraGate can't block an action it doesn't carry."), h("pre", {}, `curl ${base}/v1/check -H "Authorization: Bearer AGENT_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d '{"connection":"${c.name}","action":"refund","params":{"amount":50}}'`)]], { close: "Done" }); };
    const changed = l.flatMap(c => c.tools.filter(t => t.changed).map(t => [c, t]));
    return [head("Connections", "The systems agents may reach. AstraGate keeps the real passwords.", can("admin") && btn("Connect a system", () => edit(), "main")),
      changed.length > 0 && h("div", { class: "sheet" }, changed.map(([c, t]) => h("div", { class: "ask" }, h("h2", {}, `Review the tool ${t.tool} on ${c.name}`), h("p", {}, "It is new and looks suspicious, or its description changed. It is blocked for now. A description can carry hidden instructions for your agents, so read it before accepting."), h("div", { class: "cols" }, h("div", {}, h("p", { class: "soft" }, "Before"), h("pre", {}, t.old)), h("div", {}, h("p", { class: "soft" }, "Now"), h("pre", {}, t.new))), can("admin") && btn("Accept this version", async () => { await api(`connections/${c.id}/tools/${t.tool}`, "POST", { seen: t.version }); toast("Accepted"); await render(); })))),
      l.length ? table(["Name", "Type", "Address", "Credential", "Hidden in answers", ""], l.map(c => h("tr", {}, h("td", {}, c.name, !c.enabled && h("div", {}, h("span", { class: "sig" }, "Off"))), h("td", {}, K[c.kind], c.tools.length > 0 && h("div", { class: "soft" }, c.tools.length + " tools seen")), h("td", { class: "wide" }, c.base_url, c.allow_private && h("div", { class: "soft" }, "Private network")), h("td", {}, c.has_secret ? "Saved" : "None"), h("td", {}, c.redact.map(r => me.detectors[r]).join(", ")),
        h("td", { class: "act" }, h("div", { class: "row" }, btn("How to use", () => use(c), "small"), can("admin") && [btn("Edit", () => edit(c), "small"), btn("Remove", () => sure("Remove " + c.name + "?", "Agents lose access to it right away.", "Remove", () => api("connections/" + c.id, "DELETE")), "small")])))))
        : empty("Nothing is connected", "Connect a web API, an MCP server, or an action inside your own app.", can("admin") && btn("Connect a system", () => edit(), "main"))];
  }],
  rules: ["Rules", async () => {
    const [l, ag, co] = await Promise.all([api("rules"), api("agents"), api("connections")]);
    const describe = c => [c.data && "contains " + c.data.map(d => me.detectors[d].toLowerCase()).join(" or "), c.hours && `${c.hours.outside ? "outside" : "between"} ${c.hours.from} to ${c.hours.to} (${c.hours.tz})`, ...(c.fields || []).map(f => `${f.field} ${f.op} ${f.value}`)].filter(Boolean).join(", and ");
    const edit = (r, copy) => {
      const c = r?.conditions || {}, n = h("input", { value: r?.name || "", required: true }), e = pick([["allow", "Allow"], ["ask", "Ask a person first"], ["block", "Block"]], r?.effect || "allow"), a = h("input", { value: (r?.agents || ["*"]).join(", "), required: true }), k = pick([["*", "Every connection"], ...co.map(x => [x.name, x.name])], r?.connection || "*"), ac = h("input", { value: r?.action || "", placeholder: "GET /customers/*", required: true }), need = h("input", { type: "number", min: 1, max: 5, value: r?.approvals_needed || 1 });
      const dt = Object.entries(me.detectors).map(([id, t]) => [id, ...check(t, c.data?.includes(id))]), hm = pick([["", "Any time"], ["in", "Between these times"], ["out", "Outside these times"]], c.hours ? (c.hours.outside ? "out" : "in") : ""), hf = h("input", { type: "time", value: c.hours?.from || "09:00" }), ht = h("input", { type: "time", value: c.hours?.to || "18:00" }), tz = h("input", { value: c.hours?.tz || Intl.DateTimeFormat().resolvedOptions().timeZone.replace("Asia/Calcutta", "Asia/Kolkata") });
      const f0 = c.fields?.[0], ff = h("input", { value: f0?.field || "", placeholder: "body.amount" }), fo = pick(["==", "!=", ">", ">=", "<", "<=", "contains"].map(x => [x, x]), f0?.op || ">"), fv = h("input", { value: f0?.value ?? "", placeholder: "1000" });
      const [on, onl] = check("Turned on", r?.enabled ?? true), nr = field("How many people must approve", need), times = h("div", { class: "cols" }, field("From", hf), field("To", ht), field("Time zone", tz));
      const sync = () => { nr.style.display = e.value === "ask" ? "" : "none"; times.style.display = hm.value ? "" : "none"; }; e.addEventListener("change", sync); hm.addEventListener("change", sync); sync();
      modal(r && !copy ? "Edit rule" : "Write a rule", [field("Name", n), h("div", { class: "cols" }, field("What happens", e), field("Connection", k)), nr, field("Agents", a, "Names separated by commas, tag:finance for a tag, or * for all."), field("Action", ac, "Web API: GET /customers/*. MCP: tool:send_email. One * stands for one part of a path, ** for anything."),
        h("fieldset", {}, h("legend", {}, "Only when the request contains"), h("div", { class: "cols" }, dt.map(x => x[2]))), field("Time", hm), times, h("fieldset", {}, h("legend", {}, "Only when a field matches"), h("div", { class: "cols" }, field("Field", ff), field("Compare", fo), field("Value", fv))), onl], { label: "Save rule", save: async () => {
          const cond = {}, data = dt.filter(x => x[1].checked).map(x => x[0]); if (data.length) cond.data = data; if (hm.value) cond.hours = { from: hf.value, to: ht.value, tz: tz.value, outside: hm.value === "out" }; const fields = [...(ff.value ? [{ field: ff.value.trim(), op: fo.value, value: fv.value }] : []), ...(c.fields || []).slice(1)]; if (fields.length) cond.fields = fields;
          const b = { name: n.value, effect: e.value, agents: a.value.split(",").map(x => x.trim()).filter(Boolean), connection: k.value, action: ac.value, conditions: cond, approvals_needed: +need.value, enabled: on.checked };
          await (r && !copy ? api("rules/" + r.id, "PUT", b) : api("rules", "POST", b)); toast("Rule saved"); await render(); } });
    };
    const test = () => { const a = pick(ag.map(x => [x.id, x.name])), k = pick(co.map(x => [x.name, x.name])), ac = h("input", { value: "GET /", required: true }), b = h("textarea", { rows: 4, placeholder: '{"amount": 500}' }), out = h("p", { "aria-live": "polite" });
      const d = modal("Test the rules", [h("p", {}, "Nothing is sent. This only shows what the rules would decide."), field("Agent", a), field("Connection", k), field("Action", ac), field("JSON body", b, "Optional."), h("div", { class: "row" }, btn("Test", async () => { let body = null; if (b.value.trim()) try { body = JSON.parse(b.value); } catch { throw new Error("The body isn't valid JSON."); } const r = await api("rules/test", "POST", { agent_id: a.value, connection: k.value, action: ac.value, body }); out.replaceChildren(sig(r.effect), " " + (r.rule ? `Decided by "${r.rule}".` : "No rule allows it.")); }, "main")), h("p", {}), out], { close: "Close" }); return d; };
    return [head("Rules", "Anything no rule allows is blocked. When several rules match, block wins, then ask, then allow.", h("div", { class: "row" }, ag.length > 0 && co.length > 0 && btn("Test the rules", test), can("admin") && btn("Write a rule", () => edit(), "main"))),
      l.length ? table(["Rule", "What happens", "Agents", "Connection and action", "Only when", ""], l.map(r => h("tr", {}, h("td", {}, r.name, !r.enabled && h("div", {}, h("span", { class: "sig" }, "Off"))), h("td", {}, sig(r.effect), r.effect === "ask" && r.approvals_needed > 1 && h("div", { class: "soft" }, r.approvals_needed + " people")), h("td", {}, r.agents.join(", ").replace(/^\*$/, "All")), h("td", { class: "wide" }, r.connection === "*" ? "Every connection" : r.connection, h("div", {}, h("code", {}, r.action))), h("td", { class: "wide" }, describe(r.conditions)),
        h("td", { class: "act" }, can("admin") && h("div", { class: "row" }, btn("Edit", () => edit(r), "small"), btn("Copy", () => edit({ ...r, name: r.name + " copy" }, true), "small"), btn("Remove", () => sure("Remove this rule?", r.name, "Remove", () => api("rules/" + r.id, "DELETE")), "small"))))))
        : empty("Everything is blocked", "Write a rule to let agents do something. A good first rule is allowing GET ** on one connection.", can("admin") && btn("Write a rule", () => edit(), "main"))];
  }],
  traps: ["Traps", async () => {
    const l = await api("traps"), K = { api_key: ["Fake API key", "Put it in a config file, a wiki page or a code repository."], password: ["Fake password", "Put it in a notes file or a shared folder."], email: ["Fake admin account", "Add it to a user list or a staff directory."], record: ["Fake customer record", "Add a customer with this ID to your real database."], link: ["Trap link", "Put it in a document named something like Passwords."], custom: ["Your own value", "Something that no real person or program ever uses."] };
    const place = t => t.kind === "link" ? `${me.public_url || location.origin}/t/${t.value}` : t.value;
    const add = () => { const n = h("input", { required: true, placeholder: "Old backup key on the wiki" }), k = pick(Object.entries(K).map(([a, b]) => [a, b[0]])), v = h("input", { maxlength: 500 }), vr = field("Value", v), hint = h("p", { class: "soft" }), r = pick([["alert", "Send an alert"], ["lock", "Send an alert and lock the agent out"]]);
      const sync = () => { hint.textContent = K[k.value][1]; vr.style.display = k.value === "custom" ? "" : "none"; }; k.addEventListener("change", sync); sync();
      modal("Plant a trap", [field("Name", n, "Write where you'll hide it, so an alert tells you where someone looked."), field("Type", k), hint, vr, field("When an agent only reads it", r, "If an agent tries to use it, it is always locked out.")], { label: "Create trap", save: async () => { const t = await api("traps", "POST", { name: n.value, kind: k.value, value: v.value, on_read: r.value }); setTimeout(() => showOnce("Hide this now", K[k.value][1] + " Don't use it for anything real.", place({ kind: k.value, value: t.value })), 50); await render(); } }); };
    return [head("Traps", "Fake secrets that nobody should ever touch. If one is used, someone is snooping.", can("admin") && btn("Plant a trap", add, "main")), l.length ? table(["Trap", "Type", "Value", "Triggered", ""], l.map(t => h("tr", {}, h("td", {}, t.name), h("td", {}, K[t.kind][0]), h("td", { class: "wide" }, t.value ? h("code", {}, place(t)) : "Only admins can see it"), h("td", {}, t.hits ? [h("span", { class: "sig stop" }, t.hits + (t.hits === 1 ? " time" : " times")), h("div", { class: "soft" }, when(t.last_hit))] : "Never"), h("td", { class: "act" }, can("admin") && h("div", { class: "row" }, btn("Remove", () => sure("Remove this trap?", "Take the value out of the place where you hid it too.", "Remove", () => api("traps/" + t.id, "DELETE")), "small"))))))
      : empty("No traps planted", "Create a fake key, password, customer record or link, and hide it where only an intruder would look.", can("admin") && btn("Plant a trap", add, "main"))];
  }],
  alerts: ["Alerts", async () => { const l = await api("alerts", "GET", undefined, true); return [head("Alerts", "Things a person should look at.", can("approver") && l.some(a => !a.ack_by) && btn("Mark all as seen", async () => { await api("alerts/ack", "POST", {}); await render(); })), l.length ? h("div", { class: "sheet pad" }, h("ul", { class: "list" }, l.map(alertLine))) : empty("No alerts", "Triggered traps, locked-out agents and changed tools show up here.")]; }],
  activity: ["Activity", async () => {
    const f = pages.activity.f ||= { decision: "", actor: "" }, d = pick([["", "Everything"], ["allowed", "Allowed"], ["blocked", "Blocked"], ["waiting", "Asked a person"]], f.decision), a = h("input", { value: f.actor, placeholder: "Agent or person" });
    const load = before => api(`activity?limit=100&decision=${f.decision}&actor=${encodeURIComponent(f.actor)}${before ? "&before=" + before : ""}`);
    const line = r => { const { found = [], ...x } = r.detail; return h("tr", {}, h("td", {}, when(r.ts), h("div", { class: "soft" }, "No. " + r.seq)), h("td", { class: "wide" }, r.actor.replace(/^\w+:/, "")), h("td", {}, r.decision ? sig(r.decision) : r.event.replace(/[._]/g, " ")), h("td", { class: "wide" }, r.connection && h("div", {}, r.connection), r.action && h("code", {}, r.action)), h("td", { class: "wide" }, h("details", {}, h("summary", {}, x.rule && typeof x.rule === "string" ? x.rule : x.reason || (x.status ? "Answer " + x.status : "Details")), h("pre", {}, JSON.stringify(r.detail, null, 2))), found.map(y => h("div", { class: "soft" }, me.detectors[y])))); };
    const l = await load(), t = table(["When", "Who", "What", "Where", "Why"], l.map(line)), more = btn("Show older", async () => { const o = await load(l.at(-1).seq); l.push(...o); t.querySelector("tbody").append(...o.map(line)); if (o.length < 100) more.remove(); });
    return [head("Activity", "Every decision and change. Entries are signed in a chain, so editing or deleting one can be detected.", h("div", { class: "row" }, btn("Check the log", async () => { const r = await api("activity/verify", "POST", {}); modal(r.ok ? "The log is intact" : "The log has a problem", [h("p", {}, `${r.message} ${r.entries.toLocaleString()} entries checked.`), r.checkpoint && [h("p", {}, "Keep this checkpoint somewhere outside AstraGate. It proves later that nothing before it changed."), h("div", { class: "secret mono" }, `${r.checkpoint.seq} ${r.checkpoint.mac}`)]], { close: "Done" }); }), h("a", { class: "btn", href: "/api/activity/export", download: "" }, "Download"))),
      h("form", { class: "filters", onsubmit: e => { e.preventDefault(); f.decision = d.value; f.actor = a.value.trim(); render(); } }, field("Show", d), field("Who", a), h("button", { class: "btn" }, "Filter")), l.length ? t : empty("Nothing matches", "Try a different filter."), l.length === 100 && more];
  }],
  people: ["People", async () => {
    const l = await api("users"), R = [["auditor", "Auditor: can only look"], ["approver", "Approver: can say yes or no, and stop agents"], ["admin", "Admin: manages agents, connections and rules"], ["owner", "Owner: everything, including people and settings"]];
    const add = () => { const n = h("input", { required: true }), e = h("input", { type: "email", required: true }), r = pick(R, "approver"); modal("Add a person", [field("Name", n), field("Email", e), field("Role", r)], { label: "Add person", save: async () => { const p = await api("users", "POST", { name: n.value, email: e.value, role: r.value }); setTimeout(() => showOnce("Temporary password", `Give it to ${n.value} privately. It works for 7 days. They'll choose their own when they sign in.`, p.password), 50); await render(); } }); };
    const edit = u => { const r = pick(R, u.role), [d, dl] = check("Can sign in", !u.disabled), [x, xl] = check("Give a new temporary password and turn off two-step sign-in"); modal(u.name, [field("Role", r), dl, xl], { save: async () => { const o = await api("users/" + u.id, "PUT", { role: r.value, disabled: !d.checked, reset: x.checked }); if (o.password) setTimeout(() => showOnce("Temporary password", "Give it to them privately.", o.password), 50); await render(); } }); };
    return [head("People", "Who can use this dashboard.", can("owner") && btn("Add a person", add, "main")), table(["Name", "Email", "Role", "Two-step sign-in", ""], l.map(u => h("tr", {}, h("td", {}, u.name, u.disabled && h("div", {}, h("span", { class: "sig" }, "Can't sign in"))), h("td", { class: "wide" }, u.email), h("td", {}, u.role[0].toUpperCase() + u.role.slice(1)), h("td", {}, u.mfa ? "On" : u.sso ? "Company account" : "Off"), h("td", { class: "act" }, can("owner") && h("div", { class: "row" }, btn("Edit", () => edit(u), "small"))))))];
  }],
  settings: ["Settings", async () => {
    const c = await api("settings"), own = can("owner"), am = h("input", { type: "number", min: 1, max: 10080, value: c.approval_minutes }), dl = h("input", { type: "number", min: 3, max: 10000, value: c.deny_limit }), inj = pick([["alert", "Pass it on and send an alert"], ["block", "Block it and send an alert"], ["off", "Do nothing"]], c.injection), [mf, mfl] = check("Everyone must use two-step sign-in", c.require_mfa), wh = h("input", { type: "url", placeholder: c.webhook ? "Saved. Enter a new one to replace it." : "https://hooks.slack.com/…" });
    const is = h("input", { value: c.sso?.issuer || "", placeholder: "https://login.microsoftonline.com/TENANT/v2.0" }), ci = h("input", { value: c.sso?.client_id || "" }), cs = h("input", { type: "password", autocomplete: "off", placeholder: c.sso ? "Saved" : "" }), [so, sol] = check("Only allow company sign-in. Owners can still use a password, in case the service is down.", c.sso_only);
    return [head("Settings", ""), h("div", { class: "sheet pad" }, h("h2", {}, "Your account"), h("p", {}, `${me.name}, ${me.email}. Two-step sign-in is ${me.mfa ? "on" : "off"}.`), h("div", { class: "row" }, me.has_password && btn("Change password", () => { const f = passwordForm(); modal("Change password", f.body, { save: f.save }); }), me.mfa ? btn("Turn off two-step sign-in", () => { const p = h("input", { type: "password" }), k = h("input", { inputmode: "numeric" }); modal("Turn off two-step sign-in?", [h("p", {}, "Your account will be easier to break into."), field("Password", p), field("Current code", k)], { label: "Turn off", save: async () => { await api("me/mfa/off", "POST", { password: p.value, code: k.value }); await start(); } }); }) : btn("Turn on two-step sign-in", async () => { const f = await mfaForm(start); modal("Turn on two-step sign-in", f.body, { label: "Turn on", save: f.save }); }, "main"))),
      own && [h("div", { class: "sheet pad" }, h("h2", {}, "Safety"), h("div", { class: "cols" }, field("Minutes to wait for an approval", am), field("Lock an agent out after this many blocked requests", dl, "Counted over 5 minutes.")), field("When an answer tries to give an agent orders", inj, "For example, a web page or email that says to ignore earlier instructions."), mfl, btn("Save safety settings", async () => { await api("settings", "PUT", { approval_minutes: +am.value, deny_limit: +dl.value, injection: inj.value, require_mfa: mf.checked }); toast("Saved"); await start(); }, "main")),
        h("div", { class: "sheet pad" }, h("h2", {}, "Send alerts to chat"), field("Webhook address", wh, "Works with Slack and any service that accepts JSON with a text field."), h("div", { class: "row" }, btn("Save webhook", async () => { await api("settings", "PUT", { webhook: wh.value }); toast(wh.value ? "Saved" : "Webhook removed"); await render(); }, "main"), c.webhook && btn("Send a test", async () => { await api("settings/test-webhook", "POST", {}); toast("Test sent"); }))),
        h("div", { class: "sheet pad" }, h("h2", {}, "Company sign-in"), h("p", { class: "soft" }, "Works with Microsoft Entra, Google Workspace, Okta and other OpenID Connect services. Add each person under People first."), field("Issuer address", is), h("div", { class: "cols" }, field("Client ID", ci), field("Client secret", cs)), h("p", {}, "Redirect address to register there: ", h("code", {}, (me.public_url || location.origin) + "/api/sso/callback")), sol, h("div", { class: "row" }, btn("Save company sign-in", async () => { await api("settings", "PUT", { sso: { issuer: is.value, client_id: ci.value, client_secret: cs.value }, sso_only: so.checked }); toast("Saved"); await render(); }, "main"), c.sso && btn("Remove", async () => { await api("settings", "PUT", { remove_sso: true }); await render(); })))]];
  }],
};
const sum = (chart, ago, kinds) => chart.filter(x => x.ago === ago && kinds.includes(x.decision)).reduce((a, x) => a + x.n, 0);
const alertLine = a => h("li", {}, h("div", { class: "row" }, sig(a.severity), h("strong", {}, a.title), h("span", { class: "soft" }, when(a.created))), a.detail && h("div", { class: "soft" }, a.detail), a.ack_by && h("div", { class: "soft" }, "Seen by " + a.ack_by));
const head = (t, d, action) => h("div", { class: "head" }, h("div", {}, h("h1", {}, t), d && h("p", {}, d)), action);

let turn = 0;
async function render() {
  if (!me) return;
  const mine = ++turn, id = pages[location.hash.slice(1)] ? location.hash.slice(1) : "overview";
  let body;
  try { body = await pages[id][1](); } catch (e) { if (!me) return; body = [empty("This page couldn't load", e.message, btn("Try again", render))]; }
  if (mine !== turn || !me) return;
  const m = root.querySelector("main"); m.replaceChildren(...[me.kill_switch && h("div", { class: "stopped", role: "alert" }, "All agents are stopped by the emergency switch."), body].flat(9).filter(Boolean));
  if (render.last !== id) { m.scrollTop = 0; scrollTo(0, 0); } render.last = id;
  root.querySelectorAll("nav a").forEach(a => a.getAttribute("href") === "#" + id ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
  document.title = pages[id][0] + " – AstraGate";
}
async function badges() {
  if (!me) return;
  try {
    const o = await api("overview", "GET", undefined, true);
    for (const [k, n] of [["approvals", o.pending], ["alerts", o.alert_count]]) { const a = root.querySelector(`nav a[href="#${k}"]`); a?.querySelector("b")?.remove(); if (n) a?.append(h("b", {}, n > 99 ? "99+" : n)); }
    if (o.kill_switch !== me.kill_switch) return start();
    const busy = document.querySelector("dialog") || document.querySelector("main details[open]");
    if (!busy && ["overview", "approvals", "alerts"].includes(render.last)) await render();
  } catch { /* shown on the next action */ }
}
function kill() {
  if (me.kill_switch) return sure("Let agents work again?", "Agents that were locked out one by one stay locked out.", "Start agents", async () => { await api("kill", "POST", { on: false }); await start(); });
  sure("Stop every agent now?", "All agent requests are refused until an admin starts them again.", "Stop all agents", async () => { await api("kill", "POST", { on: true }); await start(); });
}
async function start() {
  clearInterval(timer);
  try { me = await api("me"); } catch { me = null; const st = await api("state"); return st.setup ? setup() : signIn(({ failed: "Company sign-in didn't work. Ask your admin to check that you were added.", none: "That email isn't set up for company sign-in." })[new URLSearchParams(location.search).get("sso")] || ""); }
  if (location.search) history.replaceState(null, "", "/" + location.hash);
  if (me.todo) return forced(me.todo);
  root.replaceChildren(h("div", { class: "shell" }, h("header", { class: "side" }, h("div", { class: "brand" }, "AstraGate", h("small", {}, me.company)), h("nav", { "aria-label": "Main" }, Object.entries(pages).map(([k, [t]]) => h("a", { href: "#" + k }, t))),
    can("approver") && h("div", { class: "killbox" }, (!me.kill_switch || can("admin")) && h("button", { class: "kill" + (me.kill_switch ? " on" : ""), onclick: kill }, me.kill_switch ? "Start agents again" : "Stop all agents")), h("div", { class: "who" }, me.email, h("br"), h("button", { onclick: run(async () => { await api("logout", "POST", {}); me = null; signIn(); }) }, "Sign out"))), h("main", {})));
  await render(); badges(); timer = setInterval(badges, 10000);
}
addEventListener("hashchange", render);
start().catch(e => root.replaceChildren(h("p", { class: "pad" }, e.message)));

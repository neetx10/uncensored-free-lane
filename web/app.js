"use strict";
// Page content is only ever set as text, never as HTML. Sizes are set through
// the style object, which the page's security policy allows.
const $ = id => document.getElementById(id);
const RANK = { viewer: 1, operator: 2, admin: 3 };
const LANE_MS = 15 * 60 * 1000;
let me = null, tab = "Overview", shownTab = "", timer = null, newKey = null, proxyEdit = "", keyProvider = "";
const filters = { agent: "", model: "", errors: false, days: 7 };
// Provider key groups folded away, remembered by this browser.
let folded = new Set();
try { folded = new Set(JSON.parse(localStorage.getItem("freelane.folded"))); } catch {}

function build(e, props, kids) {
  for (const [k, v] of Object.entries(props || {})) {
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "vars") for (const [name, x] of Object.entries(v)) e.style.setProperty(name, x);
    else if (v !== false && v != null) e.setAttribute(k, v === true ? "" : v);
  }
  e.append(...kids.flat(Infinity).filter(k => k != null && k !== false));
  return e;
}
const el = (tag, props, ...kids) => build(document.createElement(tag), props, kids);
const svg = (tag, props, ...kids) => build(document.createElementNS("http://www.w3.org/2000/svg", tag), props, kids);
const can = role => RANK[me.role] >= RANK[role];

async function api(method, path, body) {
  const res = await fetch("/admin/api" + path, {
    method,
    headers: { "X-Requested-With": "freelane", "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && path !== "/login") showLogin();
  if (!res.ok) throw new Error(data.error?.message || res.statusText);
  return data;
}

const fail = e => { $("error").textContent = e.message; };
const button = (label, onclick, cls) => el("button", { type: "button", class: cls, onclick }, label);
function act(label, method, path, body, confirmText) {
  return button(label, async () => {
    if (confirmText && !confirm(confirmText)) return;
    try { await api(method, path, body); await render(); }
    catch (e) { fail(e); }
  });
}
// Browsers offer the clipboard API only over HTTPS or on localhost. On a plain
// HTTP private address, copy a hidden selection instead.
async function toClipboard(text) {
  if (navigator.clipboard) return navigator.clipboard.writeText(text);
  const box = el("textarea", { class: "offscreen", readonly: true }, text);
  document.body.append(box);
  box.select();
  const copied = document.execCommand("copy");
  box.remove();
  if (!copied) throw new Error("copy refused");
}
const copy = text => button("Copy", async ev => {
  const b = ev.currentTarget;
  try { await toClipboard(text); b.textContent = "Copied"; }
  catch { b.textContent = "Select and copy"; }
});

const num = n => n.toLocaleString();
const short = n => Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 }).format(n);
const secs = ms => (ms / 1000).toFixed(1) + " s";
const howLong = s => s < 90 ? s + " s" : s < 5400 ? Math.round(s / 60) + " min" : (s / 3600).toFixed(1) + " h";
const plural = (n, word) => num(n) + " " + word + (n === 1 ? "" : "s");

const panel = (title, ...kids) => el("section", { class: "panel" }, title && el("h2", null, title), kids);
const pill = (kind, text) => el("span", { class: "pill " + kind }, el("i", { class: "glyph", "aria-hidden": "true" }), text);
const stat = (label, value) => el("div", { class: "stat" }, el("span", null, label), el("b", null, value));
function meter(label, used, max) {
  const part = max ? Math.min(used / max, 1) : 0;
  return el("div", { class: "meter" + (part >= 0.8 ? " near" : "") },
    el("div", null, label, el("b", null, short(used) + " / " + short(max) + (part >= 0.8 ? " · nearly full" : ""))),
    el("s", null, el("i", { vars: { "--fill": part * 100 + "%" } })));
}

// One tooltip, shared by everything that has one.
function tip(e, text) {
  const hide = () => { $("tip").hidden = true; };
  e.addEventListener("pointerenter", () => {
    const t = $("tip"), r = e.getBoundingClientRect();
    t.textContent = text; t.hidden = false;
    t.style.left = Math.max(8, Math.min(r.left + r.width / 2 - t.offsetWidth / 2, innerWidth - t.offsetWidth - 8)) + "px";
    t.style.top = Math.max(8, r.top - t.offsetHeight - 8) + "px";
  });
  e.addEventListener("pointerleave", hide);
  return e;
}

// Each cell carries its column's name, for tables that stack on narrow screens.
function table(heads, rows, cls) {
  if (!rows.length) return el("p", { class: "muted" }, "Nothing here yet.");
  return el("div", { class: cls ? "scroll " + cls : "scroll" }, el("table", null,
    el("thead", null, el("tr", null, heads.map(h => el("th", null, h)))),
    el("tbody", null, rows.map(r => el("tr", null, r.map((c, i) => el("td", { "data-label": heads[i] }, c)))))));
}

function form(fields, label, submit, onError = fail) {
  const inputs = fields.map(f => f.options
    ? el("select", { name: f.name, "aria-label": f.name }, f.options.map(o => el("option", { value: o }, o)))
    : el("input", { name: f.name, type: f.type || "text", placeholder: f.hint, "aria-label": f.hint, autocomplete: f.type === "password" ? "new-password" : "off",
      autocapitalize: f.exact && "off", autocorrect: f.exact && "off", spellcheck: f.exact && "false" }));
  return el("form", { class: "row", onsubmit: async ev => {
    ev.preventDefault();
    const target = ev.target, data = Object.fromEntries(new FormData(target));
    try { await submit(data); target.reset(); document.activeElement.blur(); await render(); }
    catch (e) { onError(e, target); }
  } }, inputs, el("button", { class: "primary" }, label));
}

// Changes an agent's hourly limit; its key stays the same.
function limitForm(a, path) {
  const input = el("input", { name: "limit", type: "number", min: 1, max: 100000, required: true, value: a.hourly_limit, "aria-label": "Hourly limit for " + a.name });
  return el("form", { class: "row limit", onsubmit: async ev => {
    ev.preventDefault();
    try { await api("POST", path + "/limit", { hourly_limit: +input.value }); input.blur(); await render(); }
    catch (e) { fail(e); }
  } }, el("small", null, "Hourly limit"), input, el("button", null, "Save"));
}

function msUntilReset(hourUTC = 0) {
  const d = new Date();
  d.setUTCHours(hourUTC, 0, 0, 0);
  if (d.getTime() <= Date.now()) d.setUTCDate(d.getUTCDate() + 1);
  return d.getTime() - Date.now();
}

function fmtReset(hourUTC = 0) {
  const ms = msUntilReset(hourUTC);
  return "Resets in " + Math.floor(ms / 3600000) + " h " + (Math.floor(ms / 60000) % 60) + " min (" + String(hourUTC).padStart(2, "0") + ":00 UTC)";
}

// The lane board: each model is a lane, each attempt a mark placed by its time.
function laneBoard(o, rows) {
  const providers = Object.fromEntries(o.providers.map(p => [p.id, p]));
  const state = m => {
    const p = providers[m.provider];
    if (!m.enabled) return ["idle", "off", false];
    if (p.spend_stop) return ["bad", "stopped", false];
    if (!m.has_key) return ["idle", "no key", false];
    if (p.daily_tokens && p.used_tokens >= p.daily_tokens) return ["warn", "used up today", false];
    if (p.daily_reqs && p.used_reqs >= p.daily_reqs) return ["warn", "used up today", false];
    if (m.daily_reqs && m.used_reqs >= m.daily_reqs) return ["warn", "used up today", false];
    if (m.cooldown_seconds) return ["bad", "cooling " + m.cooldown_seconds + " s", false];
    if (m.resting_seconds) return ["warn", "resting " + howLong(m.resting_seconds), false];
    if (m.failures) return ["warn", "testing next", true];
    return ["good", "ready", true];
  };

  const now = Date.now();
  let span = LANE_MS; // shorter if the newest 100 requests do not reach that far back
  if (rows.length === 100) span = Math.max(60000, Math.min(LANE_MS, now - Date.parse(rows[99].time)));
  const marks = {};
  let turnedAway = 0;
  for (const r of rows) {
    let at = Date.parse(r.time);
    if (now - at > span) continue;
    if (!r.attempts?.length) turnedAway++;
    for (const a of r.attempts || []) {
      (marks[a.model] ||= []).push({ at, a, agent: r.agent });
      at += a.ms;
    }
  }

  const ids = o.models.map(m => m.id);
  const swap = (i, j) => { const order = [...ids]; [order[i], order[j]] = [order[j], order[i]]; return order; };
  let open = 0;
  const lanes = o.models.map((m, i) => {
    const [kind, word, usable] = state(m), mine = marks[m.id] || [];
    if (usable) open++;
    const failed = mine.filter(x => x.a.result !== "ok").length;
    return el("div", { class: "lane" + (usable ? "" : " closed") },
      el("div", { class: "lane-head" },
        el("span", { class: "lane-no", title: "Position in auto-free" }, String(i + 1)),
        el("div", { class: "lane-name" }, el("b", null, m.id),
          el("small", null, providers[m.provider].name + " · " + short(m.context) + " context"))),
      el("div", { class: "track", role: "img", "aria-label": plural(mine.length, "attempt") + ", " + failed + " failed" },
        mine.map(x => tip(el("span", {
          class: "mark" + (x.a.result === "ok" ? "" : " fail"),
          vars: { "--x": String(Math.max(0, Math.min(1, 1 - (now - x.at) / span))) },
        }), new Date(x.at).toLocaleTimeString() + " · " + x.agent + (x.a.key ? " · " + x.a.key : "") + "\n" + x.a.result + " in " + secs(x.a.ms)))),
      el("div", { class: "lane-foot" },
        el("span", { class: "row" }, pill(kind, word),
          m.daily_reqs > 0 && el("span", null, "today " + num(m.used_reqs) + "/" + num(m.daily_reqs)),
          m.limits.concurrency > 0 && el("span", null, "running " + m.limits.in_flight + "/" + m.limits.concurrency),
          m.limits.rpm > 0 && el("span", null, "this minute " + m.limits.requests_in_window + "/" + short(m.limits.rpm)),
          m.last_error && el("span", null, "last error: " + m.last_error)),
        el("span", { class: "row" },
          can("operator") && m.failures > 0 && act("Reset cooldown", "POST", "/models/reset", { id: m.id }),
          can("admin") && i > 0 && act("Move up", "POST", "/models/order", { order: swap(i, i - 1) }),
          can("admin") && act(m.enabled ? "Turn off" : "Turn on", "POST", "/models/enable", { id: m.id, enabled: !m.enabled }))));
  });

  const headline = !lanes.length ? "No free models found yet" : !open ? "No lane is open"
    : open === lanes.length ? "All lanes open" : open + " of " + lanes.length + " lanes open";
  const minutes = Math.round(span / 60000);
  return { headline, kind: !open ? "bad" : open === lanes.length ? "good" : "warn", board: panel("Lanes",
    el("p", { class: "muted" }, "auto-free tries them from the top, skipping any that cannot take the request. Marks show the last " + plural(minutes, "minute") + "."),
    lanes,
    lanes.length > 0 && el("div", { class: "axis", "aria-hidden": "true" }, el("div", null,
      el("span", null, minutes + " min ago"), el("span", null, "now"))),
    el("div", { class: "legend" },
      el("span", null, el("i", { class: "key k-ok" }), "answered"),
      el("span", null, el("i", { class: "key k-fail" }), "failed"),
      turnedAway > 0 && el("span", null, plural(turnedAway, "request") + " turned away before reaching a model"))) };
}

function providerCard(p) {
  const hasDaily = p.daily_tokens > 0 || p.daily_reqs > 0 || p.per_model_daily;
  return el("section", { class: "panel provider" },
    el("header", null, el("h3", null, p.name), p.active_key ? pill("good", p.rotate ? p.active_key : "key: " + p.active_key) : pill("idle", "no active key")),
    p.daily_tokens > 0 && meter("Free tokens today (estimate)", p.used_tokens, p.daily_tokens),
    p.daily_reqs > 0 && meter("Free requests today", p.used_reqs, p.daily_reqs),
    p.per_model_daily && p.per_model_reqs > 0 && el("small", null, num(p.per_model_reqs) + " free requests/day per model per key."),
    hasDaily && el("small", null, fmtReset(p.reset_hour_utc)),
    p.account.rpm ? [meter("Requests this minute", p.account.requests_in_window, p.account.rpm),
      meter("Running now", p.account.in_flight, p.account.concurrency)] : el("small", null, "Limits are counted per model."));
}

function columns(rows, days, slot, models) {
  const list = [], start = Date.now() - (days - 1) * 86400000;
  for (let i = 0; i < days; i++) list.push(new Date(start + i * 86400000).toISOString().slice(0, 10));
  const byDay = {};
  for (const r of rows) {
    const d = (byDay[r.day] ||= {});
    d[r.model] = (d[r.model] || 0) + r.requests;
  }
  const total = d => Object.values(byDay[d] || {}).reduce((a, b) => a + b, 0);
  const max = Math.max(1, ...list.map(total));
  return el("div", { class: "chart" },
    el("div", { class: "yaxis" }, el("span", null, short(max)), el("span", null, "0")),
    el("div", { class: "columns" + (days > 60 ? " dense" : "") }, list.map(day => {
      const d = byDay[day] || {};
      return tip(el("div", { class: "column", role: "img", "aria-label": day + ": " + total(day) + " requests" },
        models.filter(m => d[m]).map(m => el("i", { class: slot(m), vars: { "--h": d[m] / max * 96 + "%" } }))),
        [day + ": " + plural(total(day), "request"), ...models.filter(m => d[m]).map(m => (m || "no model") + ": " + num(d[m]))].join("\n"));
    })),
    el("div", { class: "xaxis" }, el("span", null, list[0]), el("span", null, list[list.length - 1])));
}

function bars(rows, field, cls) {
  const sums = {};
  for (const r of rows) sums[r[field]] = (sums[r[field]] || 0) + r.requests;
  const list = Object.entries(sums).sort((a, b) => b[1] - a[1]);
  if (!list.length) return el("p", { class: "muted" }, "Nothing here yet.");
  return list.map(([name, n]) => el("div", { class: "hbar " + (cls ? cls(name) : "") },
    el("span", null, cls && el("i", { class: "key" }), name || "no model"),
    el("div", null, el("i", { vars: { "--w": n / list[0][1] * 100 + "%" } })),
    el("b", null, num(n))));
}

const views = {
  async Overview() {
    const [o, rows] = await Promise.all([api("GET", "/overview"), api("GET", "/logs")]);
    const lanes = laneBoard(o, rows);
    return [
      o.providers.map(p => p.spend_stop && el("div", { class: "notice" }, p.name + " is stopped: " + p.spend_stop + " ",
        can("admin") && act("Start again", "POST", "/spend-stop/clear", { provider: p.id }, "Have you checked the provider account for charges?"))),
      o.providers.every(p => !p.active_key) && el("div", { class: "notice" }, "No provider API key is active. An admin can add one under Provider keys."),
      el("section", { class: "panel hero" },
        el("div", null, el("h2", { class: lanes.kind }, el("i", { class: "glyph", "aria-hidden": "true" }), lanes.headline),
          el("small", null, o.queued ? plural(o.queued, "request") + " waiting for a turn" : "Nothing is waiting")),
        el("div", { class: "stats" },
          stat("Requests today", num(o.today.requests)),
          stat("Errors today", num(o.today.errors)),
          stat("Tokens in", short(o.today.tokens_in)),
          stat("Tokens out", short(o.today.tokens_out)))),
      o.resting.length > 0 && panel("Keys resting after a limit",
        table(["Key", "Provider", "Model", "Tries again in"], o.resting.map(r => [r.key, r.provider, r.model, howLong(r.seconds)]), "cards"),
        can("operator") && act("Try them now", "POST", "/keys/wake", {},
          "The providers may have asked for these waits. Try every resting key now?")),
      o.skipped.length > 0 && panel("Keys skipped after a proxy failure",
        el("p", { class: "muted" }, "Still used when nothing else can serve a request. A proxy is changed under Provider keys."),
        table(["Key", "Provider", "Tried again in"], o.skipped.map(k => [k.key, k.provider, howLong(k.seconds)]), "cards"),
        can("operator") && act("Retry proxies now", "POST", "/keys/proxy/wake", {})),
      lanes.board,
      el("div", { class: "grid" }, o.providers.map(providerCard)),
    ];
  },

  async Logs() {
    const q = new URLSearchParams({ agent: filters.agent, model: filters.model, errors: filters.errors ? "1" : "" });
    const rows = await api("GET", "/logs?" + q);
    const input = (name, hint) => el("input", { placeholder: hint, "aria-label": hint, value: filters[name],
      onchange: e => { filters[name] = e.target.value.trim(); e.target.blur(); render(); } });
    return [
      el("div", { class: "row" }, input("agent", "Agent name"), input("model", "Model ID"),
        el("label", null, el("input", { type: "checkbox", checked: filters.errors,
          onchange: e => { filters.errors = e.target.checked; e.target.blur(); render(); } }), " Problems only")),
      panel("Last 100 requests", table(["Time", "Agent", "Asked for", "Route taken", "Result", "Tokens in / out", "Took"], rows.map(r => {
        const at = new Date(r.time);
        return [
          el("div", { class: "stack" }, at.toLocaleTimeString(), el("small", null, at.toLocaleDateString())), r.agent, r.requested,
          el("div", { class: "chain" }, (r.attempts || []).map((a, i) => [i > 0 && "→",
            pill(a.result === "ok" ? "good" : a.result === "client left" ? "idle" : "bad", a.model + (a.key ? " [" + a.key + "]" : "") + (a.result === "ok" ? "" : ": " + a.result) +
              (a.retry_after_s ? " · asked to wait " + howLong(a.retry_after_s) : "") + " · " + secs(a.ms))]),
          // What the provider said when it turned a key away, or why a proxy failed, once each.
          [...new Set((r.attempts || []).map(a => a.reason).filter(Boolean))].map(t => el("small", { class: "reason" }, t))),
          pill(r.outcome === "client_left" ? "idle" : r.status >= 400 ? "bad" : "good", r.status + " " + r.outcome),
          el("div", { class: "stack" }, num(r.tokens_in) + " / " + num(r.tokens_out), r.tokens_cached > 0 && el("small", null, num(r.tokens_cached) + " cached")),
          el("div", { class: "stack" }, secs(r.total_ms), r.wait_ms >= 100 && el("small", null, "waited " + secs(r.wait_ms))),
        ];
      }), "cards")),
    ];
  },

  async Usage() {
    const [rows, o] = await Promise.all([api("GET", "/usage?days=" + filters.days), api("GET", "/overview")]);
    // A model keeps its colour whatever the period shows.
    const known = o.models.map(m => m.id).sort().slice(0, 8);
    const slot = m => known.includes(m) ? "s" + (known.indexOf(m) + 1) : "other";
    const models = [...new Set(rows.map(r => r.model))].sort();
    const sum = field => rows.reduce((a, r) => a + r[field], 0);
    return [
      el("div", { class: "row" }, el("select", { "aria-label": "Period", onchange: e => { filters.days = +e.target.value; e.target.blur(); render(); } },
        [[1, "Today"], [7, "7 days"], [30, "30 days"], [365, "1 year"]].map(([v, t]) =>
          el("option", { value: v, selected: v === filters.days }, t)))),
      el("section", { class: "panel stats" }, stat("Requests", num(sum("requests"))), stat("Errors", num(sum("errors"))),
        stat("Tokens in", short(sum("tokens_in"))), stat("Tokens out", short(sum("tokens_out")))),
      filters.days > 1 && panel("Requests per day (UTC)",
        el("div", { class: "legend" }, models.map(m => el("span", { class: slot(m) }, el("i", { class: "key" }), m || "no model"))),
        columns(rows, filters.days, slot, models)),
      el("div", { class: "grid" }, panel("By model", bars(rows, "model", slot)), panel("By agent", bars(rows, "agent"))),
      panel("Every row", table(["Day (UTC)", "Agent", "Model", "Requests", "Errors", "Tokens in", "Tokens out"], rows.map(r =>
        [r.day, r.agent, r.model || "—", num(r.requests), num(r.errors), num(r.tokens_in), num(r.tokens_out)]))),
    ];
  },

  async Agents() {
    const o = await api("GET", "/overview");
    const base = location.origin + "/v1";
    return [
      newKey && el("div", { class: "notice new-key" }, "Key for " + newKey.name + " (shown once): ", el("code", null, newKey.key), " ", copy(newKey.key), " ",
        button("I have copied it", () => { newKey = null; render(); })),
      el("section", { class: "panel connect" }, el("h2", null, "Connect a client"), el("dl", null,
        el("dt", null, "Base URL"), el("dd", null, el("code", null, base), copy(base)),
        el("dt", null, "Model"), el("dd", null, el("code", null, "auto-free"), copy("auto-free")),
        el("dt", null, "API key"), el("dd", null, "The unified key, or one made for this agent below."))),
      panel("Agent keys",
        el("p", { class: "muted" }, "\"unified\" is this deployment's general key. Separate keys per agent give fair turns and let one agent be paused without the others."),
        can("operator") && form([{ name: "name", hint: "New agent name" }, { name: "limit", type: "number", hint: "Hourly limit (optional)" }],
          "Create key", async d => { newKey = { name: d.name, ...(await api("POST", "/agents", { name: d.name, hourly_limit: +d.limit || 0 })) }; })),
      el("div", { class: "grid" }, o.agents.map(a => {
        const path = "/agents/" + encodeURIComponent(a.name);
        return el("section", { class: "panel agent" },
          el("header", null, el("h3", null, a.name), a.paused ? pill("bad", "paused") : pill("good", "active")),
          a.paused && el("small", null, a.paused),
          meter("Requests in the last hour", a.last_hour, a.hourly_limit),
          can("operator") && limitForm(a, path),
          can("operator") && el("div", { class: "row" },
            a.paused ? act("Resume", "POST", path + "/resume") : act("Pause", "POST", path + "/pause"),
            button("New key", async () => {
              if (!confirm("Replace the key for " + a.name + "? The old key stops working.")) return;
              try { newKey = { name: a.name, ...(await api("POST", path + "/rotate")) }; await render(); }
              catch (e) { fail(e); }
            }),
            act("Remove", "DELETE", path, null, "Remove " + a.name + "? Its key stops working.")));
      })),
    ];
  },

  async "Provider keys"() {
    const [keys, providers] = await Promise.all([api("GET", "/keys"), api("GET", "/providers")]);
    const byId = Object.fromEntries(providers.map(p => [p.id, p]));
    // Test results and errors appear beside what was pressed, with one status
    // element per form, group header or row so concurrent tests never overwrite
    // each other. If a redraw detached the control, errors fall back to fail().
    const statuses = new WeakMap();
    const report = (from, kind, text) => {
      if (!from?.isConnected) {
        if (kind === "error") fail(new Error(text));
        return;
      }
      const block = from.closest("form") || from.closest(".group-head");
      const anchor = block || from.parentElement;
      let status = statuses.get(anchor);
      if (!status) {
        status = el("p", { role: "status" });
        statuses.set(anchor, status);
        if (block) block.after(status); else anchor.append(status);
      }
      status.className = kind + " outcome";
      status.textContent = text;
      status.scrollIntoView({ block: "nearest" });
    };
    const failed = (e, from) => report(from, "error", e.message);
    const keyAct = (label, method, path, body, confirmText) => button(label, async ev => {
      const from = ev.currentTarget;
      if (confirmText && !confirm(confirmText)) return;
      try { await api(method, path, body); await render(); }
      catch (e) { failed(e, from); }
    });
    const runTest = async (payload, from) => {
      $("error").textContent = "";
      report(from, "muted", "Testing proxy...");
      try {
        const res = await api("POST", "/keys/proxy/test", payload);
        report(from, "notice new-key", "Proxy OK (" + res.status + ") in " + res.ms + " ms via " + res.proxy + ".");
      } catch (e) { failed(e, from); }
    };
    const signupLink = (url, label = "Get key ↗") => url && el("a", {
      href: url, target: "_blank", rel: "noopener noreferrer", class: "link-btn",
    }, label);
    const providerSelect = el("select", { name: "provider", "aria-label": "provider" },
      providers.map(p => el("option", { value: p.id, selected: p.id === keyProvider }, p.name)));
    const providerHint = el("p", { class: "muted key-hint" });
    const updateHint = () => {
      keyProvider = providerSelect.value;
      const p = byId[keyProvider];
      const text = p ? [p.limit_note, p.note].filter(Boolean).join(" · ") : "";
      providerHint.replaceChildren(...[text, p?.signup_url && " ", p?.signup_url && el("a", {
        href: p.signup_url, target: "_blank", rel: "noopener noreferrer", class: "signup-link",
      }, "Sign up / get " + p.name + " key ↗")].filter(Boolean));
    };
    providerSelect.addEventListener("change", updateHint);
    updateHint();

    // The form at the top chooses the provider; each group's own is already set.
    const keyForm = (provider, attrs, before, after) => {
      const field = (name, type, hint, more) => el("input", { name, type, placeholder: hint, "aria-label": hint, autocomplete: "off", ...more });
      const proxy = field("proxy_url", "text", "Proxy URL (optional)", { autocapitalize: "off", autocorrect: "off", spellcheck: "false" });
      return el("form", { ...attrs, onsubmit: async ev => {
        ev.preventDefault();
        const target = ev.target, d = { ...Object.fromEntries(new FormData(target)), provider: provider() };
        try {
          const p = byId[d.provider];
          let free_only = false;
          if (p?.needs_free_confirm) {
            free_only = confirm(p.confirm_text || ("Confirm this " + p.name + " key cannot spend money."));
            if (!free_only) return;
          }
          await api("POST", "/keys", { ...d, free_only });
          const keep = providerSelect.value;
          target.reset();
          providerSelect.value = keep;
          updateHint();
          document.activeElement.blur();
          await render();
        } catch (e) { failed(e, target); }
      } },
        before,
        field("label", "text", "Label"),
        field("key", "password", "API key", { autocomplete: "new-password" }),
        proxy,
        button("Test proxy", ev => runTest({ provider: provider(), proxy_url: proxy.value }, ev.currentTarget)),
        el("button", { class: "primary" }, "Add key"),
        after);
    };
    const addForm = keyForm(() => providerSelect.value, { class: "row" }, providerSelect);

    const editing = keys.find(k => k.id === proxyEdit);
    // Shown as typed, so that a mistake can be seen and corrected.
    const editInput = editing && el("input", { name: "proxy_url", type: "text",
      placeholder: "http://, https://, socks5:// or socks5h://host:port",
      "aria-label": "Proxy URL for " + editing.label, autocomplete: "off",
      autocapitalize: "off", autocorrect: "off", spellcheck: "false" });

    // Per-provider group cards (grouped like freellmapi's Keys page).
    const groups = providers.map(p => {
      const mine = keys.filter(k => k.provider === p.id);
      const on = !!p.rotating;
      const canRotate = on || mine.length > 1;
      const toggle = el("button", {
        type: "button",
        role: "switch",
        "aria-checked": String(on),
        "aria-label": "Rotate " + p.name + " keys in turn",
        class: "switch" + (on ? " on" : ""),
        disabled: !canRotate,
        title: canRotate ? (on ? "Stop rotating keys" : "Use all keys in turn") : "Add at least 2 keys to turn on rotation",
        onclick: async ev => {
          const from = ev.currentTarget;
          if (!on && !confirm("Turn on rotation for " + p.name + "? If these keys belong to different free accounts, this breaks the provider's terms and the accounts can be banned.")) return;
          try { await api("POST", "/keys/rotation", { provider: p.id, on: !on }); await render(); }
          catch (e) { failed(e, from); }
        },
      }, el("i", { "aria-hidden": "true" }));

      // "+ Add key" opens this inside the group, so the page stays where it is.
      const own = keyForm(() => p.id, { class: "row new-key-row", "aria-label": "Add a " + p.name + " key", hidden: true }, null,
        button("Cancel", () => {
          own.reset();
          own.hidden = true;
          statuses.get(own)?.remove();
          statuses.delete(own);
        }));
      const shut = folded.has(p.id);
      // Folding changes what is there, without a redraw that would empty a form.
      const show = open => {
        if (open) folded.delete(p.id); else folded.add(p.id);
        try { localStorage.setItem("freelane.folded", JSON.stringify([...folded])); } catch {}
        section.classList.toggle("shut", !open);
        fold.setAttribute("aria-expanded", String(open));
        body.hidden = !open;
        if (!open) own.hidden = true;
      };
      const fold = el("button", { type: "button", class: "fold", "aria-expanded": String(!shut), "aria-controls": "keys-" + p.id,
        onclick: () => show(folded.has(p.id)) }, p.name);
      const body = el("div", { class: "group-body", id: "keys-" + p.id, hidden: shut });
      const section = el("section", { class: "panel key-group" + (shut ? " shut" : ""), "data-provider": p.id },
        el("header", { class: "group-head" },
          el("div", { class: "group-title" },
            el("h2", null, fold),
            el("code", { class: "handle" }, p.handle),
            pill(mine.length ? "good" : "idle", plural(mine.length, "key")),
            p.spend_stop && pill("bad", "stopped")),
          el("div", { class: "group-actions" },
            el("label", { class: "switch-wrap" + (canRotate ? "" : " muted") },
              el("span", null, "Rotate"), toggle),
            signupLink(p.signup_url),
            button("+ Add key", () => {
              show(true);
              own.hidden = false;
              own.elements.label.focus();
            }))),
        // Warnings stay in sight when the group is folded.
        p.spend_stop && el("p", { class: "error" }, p.name + " is stopped: " + p.spend_stop),
        p.balance_problem && el("p", { class: "error" }, p.balance_problem),
        own, body);
      body.append(...[
        el("p", { class: "muted group-meta" }, p.limit_note),
        p.note && el("small", { class: "group-note" }, p.note),
        p.balance_watch && el("small", { class: "group-note" }, p.balance_watch),
        mine.length
          ? table(["Label", "Ends in", "Proxy", "Added", "Status", ""], mine.map(k => [
              k.label,
              "…" + k.last4,
              k.proxy ? el("code", null, k.proxy) : el("span", { class: "muted" }, "direct"),
              new Date(k.added).toLocaleDateString(),
              k.rotating ? pill("good", "in turn") : k.active ? pill("good", "active") : pill("idle", "stored"),
              [ !k.active && !k.rotating && keyAct("Use this", "POST", "/keys/" + k.id + "/activate"),
                button(proxyEdit === k.id ? "Close" : "Proxy", () => { proxyEdit = proxyEdit === k.id ? "" : k.id; render(); }),
                k.proxy && button("Test proxy", ev => runTest({ id: k.id }, ev.currentTarget)),
                keyAct("Remove", "DELETE", "/keys/" + k.id, null, "Remove the key " + k.label + "?") ],
            ]), "cards")
          : el("p", { class: "muted group-empty" }, "No keys stored for " + p.name + " yet."),
        editing && editing.provider === p.id && el("form", { class: "row proxy-edit", onsubmit: async ev => {
          ev.preventDefault();
          const target = ev.target;
          try {
            await api("POST", "/keys/" + editing.id + "/proxy", { proxy_url: editInput.value });
            proxyEdit = "";
            await render();
          } catch (e) { failed(e, target); }
        } },
          el("small", null, "Proxy for " + editing.label + (editing.proxy ? " (" + editing.proxy + ")" : " (direct)")),
          editInput,
          el("button", { class: "primary" }, "Save"),
          button("Test", ev => runTest({ id: editing.id, proxy_url: editInput.value }, ev.currentTarget)),
          editing.proxy && button("Clear proxy", async ev => {
            const from = ev.currentTarget;
            if (!confirm("Remove the proxy from " + editing.label + "?")) return;
            try { await api("POST", "/keys/" + editing.id + "/proxy", { proxy_url: "" }); proxyEdit = ""; await render(); }
            catch (e) { failed(e, from); }
          }),
          button("Cancel", () => { proxyEdit = ""; render(); }))].filter(Boolean));
      return section;
    });

    return [
      panel("Add a key",
        el("p", { class: "muted" }, "Keys and proxy URLs are stored encrypted and cannot be read back. Each provider group uses its active key, unless you turn on rotation for that group. Rotation across separate free accounts may violate provider terms and risk bans."),
        addForm,
        providerHint,
        el("small", null, "Proxy URLs accept http://, https://, socks5:// or socks5h:// (optional user:pass@). Leave empty for the router's default connection.")),
      ...groups,
    ];
  },

  async Users() {
    const users = await api("GET", "/users");
    return [
      panel("Add or change a user",
        el("p", { class: "muted" }, "Saving an existing name changes its role; leave the password empty to keep it."),
        form([{ name: "name", hint: "User name" }, { name: "password", type: "password", hint: "Password (12+ characters)" },
          { name: "role", options: ["viewer", "operator", "admin"] }], "Save user", d => api("POST", "/users", d))),
      panel("Users", table(["Name", "Role", ""], users.map(u => [u.name, u.role,
        act("Remove", "DELETE", "/users/" + encodeURIComponent(u.name), null, "Remove " + u.name + "?")]))),
    ];
  },

  async Audit() {
    const rows = await api("GET", "/audit");
    return [ panel("Changes and events",
      table(["Time", "Who", "Action", "Target"], rows.map(a => [new Date(a.time).toLocaleString(), a.user, a.action, a.target || ""]))) ];
  },

  async Account() {
    return [ panel("Change your password",
      form([{ name: "current", type: "password", hint: "Current password" }, { name: "new", type: "password", hint: "New password (12+ characters)" }],
        "Change password", async d => { await api("POST", "/password", d); alert("Password changed."); })) ];
  },
};

const icons = {
  Overview: "M4 6h16M4 12h12M4 18h8", Logs: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
  Usage: "M5 20v-7M12 20V4M19 20v-11", Agents: "M12 12a4 4 0 100-8 4 4 0 000 8zM4 20c1-4 4-6 8-6s7 2 8 6",
  "Provider keys": "M14 8a4 4 0 11-4 4M10 12l-7 7v2h3l1-2h2v-2h2l2-2", Users: "M9 11a3 3 0 100-6 3 3 0 000 6zM3 19c.6-3 3-5 6-5s5.400 2 6 5M16 5a3 3 0 010 6M17 14c2 .5 3.500 2.300 4 5",
  Audit: "M6 3h9l4 4v14H6zM9 12h6M9 16h6", Account: "M6 11h12v9H6zM9 11V8a3 3 0 016 0v3",
};
const needs = { "Provider keys": "admin", Users: "admin", Audit: "admin" };
const live = ["Overview", "Logs"];

async function render() {
  clearTimeout(timer);
  if (!me) return;
  $("tabs").replaceChildren(...Object.keys(views).filter(t => !needs[t] || can(needs[t])).map(t =>
    el("button", { type: "button", "aria-current": t === tab && "page", onclick: () => { if (t !== tab) proxyEdit = ""; tab = t; render(); } },
      svg("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, svg("path", { d: icons[t] })), t)));
  $("title").textContent = tab;
  try {
    const shown = tab, content = await views[tab]();
    if (shown !== tab || !me) return;
    $("tip").hidden = true;
    $("view").classList.toggle("enter", shown !== shownTab); // animate on a new page, not on refresh
    shownTab = shown;
    $("view").replaceChildren(...content.flat().filter(Boolean));
    $("error").textContent = "";
  } catch (e) { fail(e); }
  schedule();
}

// Overview and Logs refresh while the page is visible and nobody is typing.
function schedule() {
  clearTimeout(timer);
  if (me && live.includes(tab) && !document.hidden) timer = setTimeout(refresh, 10000);
}
function refresh() {
  if (document.activeElement?.matches("input:not([type=checkbox]), select")) schedule(); else render();
}
// Coming back to the page must not wipe a half-filled form on the other pages.
document.addEventListener("visibilitychange", () => {
  clearTimeout(timer);
  if (me && !document.hidden && live.includes(tab)) refresh();
});

// Signed out: offer first-time setup while there is no user, otherwise sign-in.
async function showLogin() {
  me = null; newKey = null; proxyEdit = ""; keyProvider = ""; shownTab = ""; clearTimeout(timer);
  $("view").replaceChildren(); $("tip").hidden = true;
  $("app").hidden = true;
  let needed = false;
  try { needed = (await api("GET", "/setup")).needed; } catch {}
  if (me) return;
  $("loginForm").hidden = needed; $("setupForm").hidden = !needed;
  $("login").hidden = false;
}
function showApp(user, first = "Overview") {
  me = user; tab = first;
  $("who").textContent = me.user + " (" + me.role + ")";
  $("login").hidden = true; $("app").hidden = false;
  render();
}

$("loginForm").addEventListener("submit", async ev => {
  ev.preventDefault();
  const target = ev.target;
  $("loginError").textContent = "";
  try { const u = await api("POST", "/login", Object.fromEntries(new FormData(target))); target.reset(); showApp(u); }
  catch (e) { $("loginError").textContent = e.message; }
});
$("setupForm").addEventListener("submit", async ev => {
  ev.preventDefault();
  const target = ev.target, data = Object.fromEntries(new FormData(target));
  $("setupError").textContent = "";
  if (data.password !== data.again) { $("setupError").textContent = "The two passwords are not the same."; return; }
  try {
    const u = await api("POST", "/setup", { code: data.code, user: data.user, password: data.password });
    target.reset();
    // The unified key is shown once, on the page that explains how to use it.
    if (u.key) newKey = { name: "unified", key: u.key };
    showApp(u, u.key ? "Agents" : "Overview");
  } catch (e) {
    $("setupError").textContent = e.message;
    const { needed } = await api("GET", "/setup").catch(() => ({ needed: true }));
    if (!needed) { $("loginError").textContent = e.message; showLogin(); }
  }
});
$("logout").addEventListener("click", async () => { try { await api("POST", "/logout"); } finally { showLogin(); } });
api("GET", "/me").then(u => showApp(u), showLogin);

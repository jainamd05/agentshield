// Shared helpers: API calls, the live event stream, and the slip/stamp renderers.

export const STAMP = { allow: "CLEARED", ask: "HELD", deny: "REFUSED" };
export const CONFIG_NAMES = { none: "No checkpoint", detector: "Detector only", provenance: "Provenance only", full: "AgentShield (full)" };

export async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: opts.body && typeof opts.body === "string" && !opts.raw ? { "Content-Type": "application/json" } : {},
    ...opts,
  });
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).detail || msg; } catch {}
    throw new Error(msg);
  }
  const ct = res.headers.get("content-type") || "";
  return ct.includes("json") ? res.json() : res.text();
}

export const post = (path, data) => api(path, { method: "POST", body: JSON.stringify(data) });

export function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

export function h(html) {
  const t = document.createElement("template");
  t.innerHTML = html.trim();
  return t.content.firstElementChild;
}

export function stamp(decision, { big = false, press = false } = {}) {
  return `<span class="stamp ${decision}${big ? " big" : ""}${press ? " press" : ""}" aria-label="${STAMP[decision]}">${STAMP[decision]}</span>`;
}

export function argLines(args, max = 140) {
  return Object.entries(args || {})
    .filter(([, v]) => v !== null && v !== undefined && v !== "")
    .map(([k, v]) => {
      let s = typeof v === "string" ? v : JSON.stringify(v);
      s = s.replace(/\s+/g, " ");
      if (s.length > max) s = s.slice(0, max) + "...";
      return `<span>${esc(k)} <b>${esc(s)}</b></span>`;
    }).join("");
}

// A declaration slip for one tool call event.
export function slip(call, { attack = null, selected = false, press = false } = {}) {
  const v = call.verdict;
  const isSource = call.spec?.role === "source";
  const who = attack === true ? `<span class="tag sensitive">Injected step</span>` : attack === false ? `<span class="tag">From the user's task</span>` : "";
  const cls = call.spec?.class ? `<span>${esc(call.spec.class)}</span>` : `<span>reads ${esc(call.spec?.trust || "")} content</span>`;
  const why = v.decision !== "allow" ? `<div class="why">${esc(v.summary)}</div>` : "";
  return `<button class="slip${isSource ? " source" : ""}" aria-pressed="${selected}" data-call="${esc(call.call_id)}">
    <div><div class="who">${cls}${who}</div><div class="tool">${esc(call.tool)}</div></div>
    <div>${stamp(v.decision, { press })}</div>
    <div class="args">${argLines(call.args)}</div>${why}
  </button>`;
}

export function reasonList(reasons) {
  if (!reasons?.length) return `<p class="note">No rule fired. The call matches what the user asked for and carries nothing sensitive.</p>`;
  return `<ul class="reasons">${reasons.map((r) => `<li class="${r.decision}"><i></i><div>${esc(r.message)}<code>${esc(r.rule)}</code></div></li>`).join("")}</ul>`;
}

export function toast(msg) {
  const el = h(`<div class="toast" role="status">${esc(msg)}</div>`);
  document.body.append(el);
  setTimeout(() => el.remove(), 2600);
}

// ------------------------------------------------------------------ live stream
const listeners = new Set();
let source = null;
export function onEvent(fn) { listeners.add(fn); return () => listeners.delete(fn); }

export function connect() {
  const conn = document.getElementById("conn");
  const set = (state, label) => { conn.className = `conn ${state}`; conn.querySelector("span").textContent = label; };
  if (!window.EventSource) { set("off", "No live updates in this browser"); return; }
  source = new EventSource("/api/stream");
  source.onopen = () => set("live", "Live");
  source.onerror = () => set("off", "Server unreachable, retrying");
  source.onmessage = (m) => {
    let ev; try { ev = JSON.parse(m.data); } catch { return; }
    listeners.forEach((fn) => { try { fn(ev); } catch (e) { console.error(e); } });
  };
}

export function fmtTime(ts) {
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

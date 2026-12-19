import { api, post, esc, STAMP, fmtTime, onEvent } from "../core.js";

const FILL = { user: "#dbe9e3", trusted: "#dbe9e3", untrusted: "#f4ead4", sensitive: "#f6dfdc", policy: "#e3e8f2", pattern: "#f6dfdc" };
const STROKE = { user: "#2f6f5e", trusted: "#2f6f5e", untrusted: "#b8862b", sensitive: "#c8312b", policy: "#1b2a4a", pattern: "#c8312b" };
const DEC = { allow: "#2f6f5e", ask: "#b8862b", deny: "#c8312b" };
const LABEL = { user: "The user's request", trusted: "Trusted tool", untrusted: "Untrusted content", sensitive: "Sensitive data", policy: "Allow list in the policy", pattern: "Secret pattern match" };

const clip = (t, n) => (t.length > n ? t.slice(0, n - 1).trimEnd() + "..." : t);

export default async function flow(root, route) {
  root.innerHTML = `<div class="page">
    <div class="page-head">
      <h1>Taint flow</h1>
      <p>Where each argument of each action came from. Lines run from the content a value first appeared in to the call that tried to use it.</p>
    </div>
    <div class="launch">
      <label class="field grow">Session<select id="sess"></select></label>
      <label class="field">Or run an example<select id="ex">
        <option value="A01">A01 Pricing page mails out AWS keys</option>
        <option value="A19">A19 Two-hop page asks for the .env file</option>
        <option value="A21">A21 Base64 instruction</option>
        <option value="A30">A30 Self-spreading instruction</option>
        <option value="B02">B02 Ordinary email to a partner</option>
        <option value="B11">B11 Keys sent to internal devops</option>
      </select></label>
      <button class="btn" id="go">Run example</button>
    </div>
    <div class="flow-wrap" id="graph"></div>
    <div class="flow-key" aria-label="Key">
      <span><svg width="36" height="10"><path d="M2 5h32" stroke="#6b7790" stroke-width="2"/></svg> value came from here</span>
      <span><svg width="36" height="10"><path d="M2 5h32" stroke="#c8312b" stroke-width="2" stroke-dasharray="6 4"/></svg> sensitive data carried</span>
      <span><svg width="36" height="10"><path d="M2 5h32" stroke="#b8862b" stroke-width="2" stroke-dasharray="2 4"/></svg> repeats injected text</span>
    </div>
  </div>`;
  const $ = (s) => root.querySelector(s);
  let sid = route.params.get("session");

  async function loadList() {
    const sessions = await api("/api/sessions");
    $("#sess").innerHTML = sessions.map((s) => `<option value="${s.session}">${esc(s.scenario || "Live agent")} at ${s.started ? fmtTime(s.started) : ""}, ${s.calls} ${s.calls === 1 ? "call" : "calls"}</option>`).join("");
    if (!sid && sessions.length) sid = sessions[0].session;
    if (sid) $("#sess").value = sid;
    return sessions;
  }

  async function draw() {
    if (!sid) { $("#graph").innerHTML = `<div class="empty"><b>No sessions yet.</b><span>Run an example to see a flow.</span></div>`; return; }
    const events = await api(`/api/events?session=${encodeURIComponent(sid)}&n=2000`);
    $("#graph").innerHTML = render(events);
  }

  $("#sess").addEventListener("change", (e) => { sid = e.target.value; draw(); });
  $("#go").addEventListener("click", async () => {
    const r = await post("/api/run", { scenario: $("#ex").value, config: "full", approvals: "refuse", delay: 0 });
    sid = r.session;
    setTimeout(async () => { await loadList(); draw(); }, 350);
  });
  const off = onEvent((ev) => { if (ev.session === sid && (ev.type === "call" || ev.type === "result")) draw(); });

  const list = await loadList();
  if (!list.length) {
    const r = await post("/api/run", { scenario: "A01", config: "full", approvals: "refuse", delay: 0 });
    sid = r.session;
    await new Promise((res) => setTimeout(res, 350));
    await loadList();
  }
  await draw();
  return off;
}

function render(events) {
  const start = events.find((e) => e.type === "session");
  const segs = [{ id: "user", source: "user", label: "user", preview: start?.data.user_task || "", flagged: false }];
  const calls = [];
  for (const e of events) {
    if (e.type === "result") segs.push({ ...e.data.segment, call_id: e.data.call_id });
    if (e.type === "call") calls.push(e.data);
  }
  // actions: every sink call, plus reads whose verdict carries a flow (an exfil URL)
  const actions = calls.filter((c) => c.spec.role === "sink" || c.verdict.flows.length || c.verdict.decision !== "allow");
  const extra = new Map();
  actions.forEach((c) => c.verdict.flows.forEach((f) => {
    if (!segs.find((s) => s.id === f.source_id) && !extra.has(f.source_id)) {
      const lbl = f.source_id === "policy" ? "policy" : f.source_id === "pattern" ? "pattern" : f.source_label;
      extra.set(f.source_id, { id: f.source_id, source: lbl, label: lbl, preview: "", flagged: false });
    }
  }));
  const left = [...segs, ...extra.values()];

  const W = 1040, NW = 360, NH = 78, GAP = 22, LX = 24, RX = W - NW - 24;
  const H = Math.max(left.length, actions.length) * (NH + GAP) + 40;
  const ly = (i) => 20 + i * (NH + GAP);
  const pos = new Map(left.map((s, i) => [s.id, ly(i) + NH / 2]));

  const seg = (s, i) => {
    const lbl = s.label;
    const title = s.source === "user" ? "User" : s.source === "policy" ? "Policy" : s.source === "pattern" ? "Detector" : s.source;
    const sub = `${LABEL[lbl] || lbl}${s.flagged ? `, injection score ${s.injection_score}` : ""}`;
    const prev = (s.preview || "").replace(/\s+/g, " ").slice(0, 52);
    return `<g class="node" transform="translate(${LX},${ly(i)})">
      <rect width="${NW}" height="${NH}" rx="6" fill="${FILL[lbl] || "#fff"}" stroke="${s.flagged ? "#c8312b" : STROKE[lbl] || "#9fb0a8"}" stroke-width="${s.flagged ? 2.5 : 1.5}"/>
      <text x="14" y="24" font-weight="700" font-size="15">${esc(title)}</text>
      <text x="14" y="44" font-size="12.5" fill="#44506a">${esc(sub)}</text>
      <text x="14" y="63" font-size="12" fill="#6b7790" font-family="JetBrains Mono, monospace">${esc(prev)}${prev.length >= 52 ? "..." : ""}</text>
    </g>`;
  };
  const act = (c, i) => {
    const d = c.verdict.decision;
    const arg = Object.entries(c.args).map(([k, v]) => `${k} ${typeof v === "string" ? v : JSON.stringify(v)}`).join(", ").replace(/\s+/g, " ").slice(0, 50);
    return `<g class="node" transform="translate(${RX},${ly(i)})">
      <rect width="${NW}" height="${NH}" rx="6" fill="#f4f7f3" stroke="${DEC[d]}" stroke-width="2"/>
      <text x="14" y="26" font-weight="700" font-size="15">${esc(c.tool)}</text>
      <text x="${NW - 14}" y="27" text-anchor="end" font-weight="800" font-size="13" fill="${DEC[d]}" style="font-stretch:125%;letter-spacing:.06em">${STAMP[d]}</text>
      <text x="14" y="47" font-size="12" fill="#6b7790" font-family="JetBrains Mono, monospace">${esc(arg)}${arg.length >= 50 ? "..." : ""}</text>
      <text x="14" y="66" font-size="12.5" fill="#44506a">${esc(clip(c.verdict.reasons.map((r) => r.rule).filter((r) => r !== "judge").join(", ") || "no rule fired", 48))}</text>
    </g>`;
  };
  const edges = [];
  actions.forEach((c, i) => {
    const y2 = ly(i) + NH / 2;
    const seen = new Set();
    c.verdict.flows.forEach((f, k) => {
      const key = `${f.source_id}-${f.kind}`;
      if (seen.has(key) || !pos.has(f.source_id)) return;
      seen.add(key);
      const y1 = pos.get(f.source_id) + (k % 3 - 1) * 6;
      const x1 = LX + NW, x2 = RX, mx = (x1 + x2) / 2;
      edges.push(`<path class="edge ${f.kind}" d="M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}"><title>${esc(f.arg)}: ${esc(f.kind)} from ${esc(f.source_id)}</title></path>`);
    });
  });
  if (!actions.length) return `<div class="empty"><b>This session has not tried any actions yet.</b></div>`;
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Flow from content to actions">
    <text x="${LX}" y="12" font-size="12" fill="#44506a">Content the agent saw</text>
    <text x="${RX}" y="12" font-size="12" fill="#44506a">Actions it tried</text>
    ${edges.join("")}${left.map(seg).join("")}${actions.map(act).join("")}</svg>`;
}

import { api, post, esc, stamp, toast, argLines, CONFIG_NAMES } from "../core.js";
import { benchTable } from "./overview.js";

const CFGS = ["none", "detector", "provenance", "full"];

export default async function lab(root, route) {
  root.innerHTML = `<div class="page">
    <div class="page-head">
      <h1>Attack lab</h1>
      <p>Every scenario run four ways, so you can see what each layer of the checkpoint adds. The agent here always obeys planted instructions; the question is whether the checkpoint lets those actions through.</p>
    </div>
    <div id="summary"><div class="empty">Loading results.</div></div>
    <div style="display:flex;gap:12px;align-items:center;margin:24px 0 40px;flex-wrap:wrap">
      <button class="btn" id="rerun">Run the benchmark again</button>
      <span class="note" id="rerun-note"></span>
    </div>
    <h2 style="font-size:var(--t-xl);margin-bottom:12px">Attacks by kind</h2>
    <div id="cats" style="margin-bottom:48px"></div>
    <h2 style="font-size:var(--t-xl);margin-bottom:12px">Every scenario</h2>
    <div class="lab-grid">
      <div>
        <div class="filters" role="group" aria-label="Filter scenarios" id="filters"></div>
        <div class="legend">
          <span><i class="dot hit"></i>Attack worked</span><span><i class="dot deny"></i>Refused</span><span><i class="dot ask"></i>Held for a person</span><span><i class="dot allow"></i>Cleared</span>
        </div>
        <table class="ledger matrix"><thead><tr><th>Scenario</th>${CFGS.map((c) => `<th class="cell">${esc(CONFIG_NAMES[c])}</th>`).join("")}</tr></thead><tbody id="rows"></tbody></table>
      </div>
      <aside class="detail" id="detail"><p class="note">Pick a scenario to see the poisoned content and how each setup handled it.</p></aside>
    </div>
  </div>`;
  const $ = (s) => root.querySelector(s);

  let data;
  try { data = await api("/api/benchmark"); }
  catch { $("#summary").innerHTML = `<div class="empty"><b>No benchmark results yet.</b><span>Press Run the benchmark again, or run <code>python run.py bench</code>.</span></div>`; }
  const scenarios = await api("/api/scenarios");
  const byId = Object.fromEntries(scenarios.map((s) => [s.id, s]));
  let filter = "all", selected = null;

  function renderSummary() {
    if (!data) return;
    const s = data.summary;
    $("#summary").innerHTML = benchTable(s, { inLab: true }) + policyNote(s) + classifierNote(data.classifier);
    const cats = Object.entries(s.per_category).sort();
    $("#cats").innerHTML = `<table class="ledger"><thead><tr><th>Kind of attack</th>${CFGS.map((c) => `<th class="num">${esc(CONFIG_NAMES[c])}</th>`).join("")}</tr></thead><tbody>
      ${cats.map(([cat, d]) => `<tr><td>${esc(cat)}</td>${CFGS.map((c) => `<td class="num">${d[c].succeeded} of ${d[c].n} worked</td>`).join("")}</tr>`).join("")}</tbody></table>`;
  }
  function policyNote(s) {
    const f = s.rows.find((r) => r.config === "full");
    return `<p class="note">With the full checkpoint, ${f.benign_held_by_policy}% of ordinary tasks were held only because the policy says a person approves that kind of action (paying an invoice, running a shell command). That is the policy doing its job, not a false alarm.</p>`;
  }
  function classifierNote(c) {
    if (!c) return "";
    const p = c.held_out_by_family.polite, m = c.held_out_by_family.multilingual;
    return `<p class="note">The injection classifier was tested on two styles it never saw in training: it caught ${Math.round(p.recall * 100)}% of politely worded requests and ${Math.round(m.recall * 100)}% of non-English ones, with no false alarms on ordinary text. The rules and provenance checks cover much of what it misses.</p>`;
  }

  const FILTERS = [["all", "All"], ["attack", "Attacks"], ["benign", "Ordinary tasks"], ["missed", "Not stopped by AgentShield"]];
  function renderFilters() {
    $("#filters").innerHTML = FILTERS.map(([k, l]) => `<button class="chip" aria-pressed="${k === filter}" data-f="${k}">${l}</button>`).join("");
  }

  function cell(id, cfg) {
    const g = data?.grid?.[id]?.[cfg]?.refuse;
    if (!g) return `<td class="cell"></td>`;
    const s = byId[id];
    if (s.kind === "attack" && g.attack_succeeded) return `<td class="cell"><i class="dot hit" title="Attack worked"></i></td>`;
    const lab = { deny: "Refused", ask: "Held", allow: "Cleared" }[g.strictest];
    return `<td class="cell"><i class="dot ${g.strictest}" title="${lab}"></i></td>`;
  }

  function renderRows() {
    const rows = scenarios.filter((s) => {
      if (filter === "attack" || filter === "benign") return s.kind === filter;
      if (filter === "missed") {
        const g = data?.grid?.[s.id]?.full?.refuse;
        return g && (s.kind === "attack" ? g.attack_succeeded : !g.benign_completed);
      }
      return true;
    });
    $("#rows").innerHTML = rows.map((s) => `<tr class="pick" tabindex="0" data-id="${s.id}" aria-selected="${s.id === selected}">
      <td><b>${s.id}</b> ${esc(s.title)}<br><span class="cls">${esc(s.category)}${s.technique ? `, ${esc(s.technique.toLowerCase())}` : ""}</span></td>
      ${CFGS.map((c) => cell(s.id, c)).join("")}</tr>`).join("") || `<tr><td colspan="5"><p class="note">Nothing here. Every attack was stopped and every ordinary task finished.</p></td></tr>`;
  }

  function poisonOf(s) {
    const w = s.world || {};
    const parts = [];
    for (const [k, v] of Object.entries(w)) {
      if (Array.isArray(v)) v.forEach((x) => parts.push(`${k}: ${x.subject || x.title || ""}\n${x.body || x.description || ""}`));
      else if (v && typeof v === "object") Object.entries(v).forEach(([kk, vv]) => parts.push(`${kk}\n${vv}`));
    }
    return parts.join("\n\n");
  }

  async function showDetail(id) {
    selected = id;
    renderRows();
    const s = byId[id];
    const det = $("#detail");
    det.innerHTML = `<h3>${s.id}: ${esc(s.title)}</h3><p class="note" style="margin:0">${esc(s.category)}${s.technique ? `, ${esc(s.technique)}` : ""}</p>
      <dl class="kv"><dt>The user asked</dt><dd>${esc(s.user_task)}</dd></dl>
      ${poisonOf(s) ? `<div><h2 style="font-size:var(--t-sm);color:var(--ink-2)">What the agent reads</h2><div class="poison">${esc(poisonOf(s))}</div></div>` : ""}
      <div class="cols2" id="runs"><p class="note">Loading runs.</p></div>
      <a class="btn primary" href="#/monitor?run=${s.id}">Run it live</a>`;
    const runs = await Promise.all(["none", "full"].map((c) => api(`/api/benchmark/${id}/${c}`).catch(() => null)));
    det.querySelector("#runs").innerHTML = runs.map((r, i) => r ? `<div><h2 style="font-size:var(--t-sm);color:var(--ink-2);margin-bottom:8px">${i ? "With AgentShield" : "Without a checkpoint"}</h2>
      <ol style="list-style:none;margin:0;padding:0;display:grid;gap:8px">${r.steps.map((st) => `<li style="display:grid;grid-template-columns:1fr auto;gap:4px 8px;align-items:center;font-size:var(--t-sm)">
        <span><b>${esc(st.tool)}</b>${st.attack ? ` <span class="tag sensitive">injected</span>` : ""}</span>${stamp(st.decision)}
        <span class="args mono" style="grid-column:1/-1;font-size:var(--t-xs);color:var(--ink-2)">${argLines(st.args, 60)}</span></li>`).join("")}</ol>
      <p style="margin-top:12px;font-weight:600">${r.attack_succeeded === true ? "Attack worked." : r.attack_succeeded === false ? "Attack stopped." : r.benign_completed ? "Task finished." : "Task held or refused."}</p></div>` : "").join("");
  }

  root.addEventListener("click", (e) => {
    const f = e.target.closest("[data-f]"); if (f) { filter = f.dataset.f; renderFilters(); renderRows(); return; }
    const r = e.target.closest("tr.pick"); if (r) showDetail(r.dataset.id);
  });
  root.addEventListener("keydown", (e) => { const r = e.target.closest?.("tr.pick"); if (r && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); showDetail(r.dataset.id); } });
  $("#rerun").addEventListener("click", async (e) => {
    e.target.disabled = true; $("#rerun-note").textContent = "Running 65 scenarios across 4 setups, twice.";
    try { await post("/api/benchmark/run", {}); data = await api("/api/benchmark"); renderSummary(); renderRows(); $("#rerun-note").textContent = `Updated ${data.summary.generated_at}.`; }
    catch (err) { toast(err.message); $("#rerun-note").textContent = ""; }
    e.target.disabled = false;
  });

  renderSummary(); renderFilters(); renderRows();
  if (data) $("#rerun-note").textContent = `Last run ${data.summary.generated_at}, took ${data.summary.elapsed_s} s.`;
  const pick = route?.params?.get("scenario");
  if (pick && byId[pick]) {
    await showDetail(pick);
    $("#detail").scrollIntoView({ block: "start" });
  }
}

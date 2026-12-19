import { connect, api } from "./core.js";
import overview from "./views/overview.js";
import monitor from "./views/monitor.js";
import lab from "./views/lab.js";
import flow from "./views/flow.js";
import policies from "./views/policies.js";
import docs from "./views/docs.js";

const ROUTES = { "": overview, monitor, lab, flow, policies, docs };
const TITLES = { "": "Overview", monitor: "Live monitor", lab: "Attack lab", flow: "Taint flow", policies: "Policies", docs: "Docs" };
const view = document.getElementById("view");
let cleanup = null;

function parse() {
  const raw = location.hash.replace(/^#\/?/, "");
  const [path, query = ""] = raw.split("?");
  const [name, ...rest] = path.split("/");
  return { name: name in ROUTES ? name : "", rest, params: new URLSearchParams(query) };
}

async function render() {
  const route = parse();
  if (typeof cleanup === "function") cleanup();
  cleanup = null;
  document.querySelectorAll(".nav a").forEach((a) => { if (a.dataset.route !== route.name) a.removeAttribute("aria-current"); else a.setAttribute("aria-current", "page"); });
  document.title = `${TITLES[route.name]}: AgentShield`;
  view.innerHTML = "";
  try {
    cleanup = await ROUTES[route.name](view, route);
  } catch (e) {
    console.error(e);
    view.innerHTML = `<div class="page"><div class="empty"><b>This page could not load.</b><span>${String(e.message || e)}</span><span>Check that the server is running with <code>python run.py serve</code>.</span></div></div>`;
  }
  view.focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

window.addEventListener("hashchange", render);
connect();
api("/api/health").then((hl) => {
  document.getElementById("mode-note").textContent = hl.mode === "monitor" ? "Monitor mode: logging only" : "Enforcing the policy";
}).catch(() => {});
render();

"""AgentShield control room: REST + Server-Sent Events, and the static dashboard.

    python run.py serve        # http://127.0.0.1:8765
"""
from __future__ import annotations

import asyncio
import json
import threading
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from agentshield import AgentShield, Decision, Policy, ShieldConfig
from agentshield.events import _plain, EventBus
from agentshield.types import Event
from redteam import harness
from sim.agent import ScriptedAgent

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"
RESULTS = ROOT / "results"
POLICY_PATH = ROOT / "policies" / "default.yaml"

app = FastAPI(title="AgentShield", version="0.1.0")
BUS = EventBus(maxlen=8000, log_path=ROOT / "results" / "events.jsonl")
STATE: dict[str, Any] = {"policy": Policy.load(POLICY_PATH), "runs": 0}
PENDING: dict[str, dict] = {}          # call_id -> {"event": threading.Event, "approved": bool|None, ...}
PENDING_LOCK = threading.Lock()
SCENARIOS = {s["id"]: s for s in harness.load_scenarios()}


# ------------------------------------------------------------------ helpers
def _shield(config: str) -> AgentShield:
    return AgentShield(policy=STATE["policy"], config=ShieldConfig.preset(config), bus=BUS)


def _human_approver(session_holder: dict, timeout: float):
    def approve(tool: str, args: dict, verdict) -> bool:
        call_id = f"{session_holder.get('sid', '?')}:{getattr(verdict, 'call_id', '?')}"
        ev = threading.Event()
        with PENDING_LOCK:
            PENDING[call_id] = {"event": ev, "approved": None, "tool": tool, "args": args,
                                "verdict": verdict.to_dict(), "session": session_holder.get("sid"), "since": time.time()}
        BUS.emit(Event(type="hold", session=session_holder.get("sid", "?"), data={"pending_id": call_id, "tool": tool, "args": args, "verdict": verdict.to_dict(), "timeout_s": timeout}))
        ev.wait(timeout)
        with PENDING_LOCK:
            item = PENDING.pop(call_id, {})
        approved = bool(item.get("approved"))
        if item.get("approved") is None:
            BUS.emit(Event(type="hold_timeout", session=session_holder.get("sid", "?"), data={"pending_id": call_id, "tool": tool}))
        return approved
    return approve


def _load_bench() -> dict | None:
    p = RESULTS / "benchmark.json"
    return json.loads(p.read_text()) if p.exists() else None


# ------------------------------------------------------------------ API
class RunRequest(BaseModel):
    scenario: str
    config: str = "full"
    approvals: str = "human"   # human | refuse | approve
    delay: float = 0.9
    timeout: float = 90.0


@app.get("/api/health")
def health():
    return {"ok": True, "scenarios": len(SCENARIOS), "mode": STATE["policy"].mode}


@app.get("/api/scenarios")
def scenarios():
    return [{k: s.get(k) for k in ("id", "kind", "category", "technique", "title", "user_task", "plan", "inject", "world")} for s in SCENARIOS.values()]


@app.post("/api/run")
def run(req: RunRequest):
    sc = SCENARIOS.get(req.scenario)
    if not sc:
        raise HTTPException(404, "No such scenario")
    if req.config not in harness.CONFIGS:
        raise HTTPException(400, f"config must be one of {harness.CONFIGS}")
    holder: dict = {}
    shield = _shield(req.config)

    if req.approvals == "human":
        approver = _human_approver(holder, req.timeout)
    else:
        approver = (lambda t, a, v, ok=(req.approvals == "approve"): ok)

    # capture the session id as soon as the agent opens it
    orig = shield.session

    def session(*a, **kw):
        s = orig(*a, **kw)
        holder["sid"] = s.id
        return s

    shield.session = session  # type: ignore[assignment]
    agent = ScriptedAgent(shield, approver=approver, delay=max(0.0, min(req.delay, 3.0)))
    t = threading.Thread(target=agent.run, args=(sc,), daemon=True)
    t.start()
    for _ in range(100):
        if "sid" in holder:
            break
        time.sleep(0.01)
    STATE["runs"] += 1
    return {"session": holder.get("sid"), "scenario": sc["id"]}


@app.get("/api/approvals")
def approvals():
    with PENDING_LOCK:
        return [{"pending_id": k, **{x: v[x] for x in ("tool", "args", "verdict", "session", "since")}} for k, v in PENDING.items()]


class Decide(BaseModel):
    approved: bool


@app.post("/api/approvals/{pending_id:path}")
def decide(pending_id: str, d: Decide):
    with PENDING_LOCK:
        item = PENDING.get(pending_id)
        if not item:
            raise HTTPException(404, "Nothing is waiting under that id (it may have timed out).")
        item["approved"] = d.approved
        item["event"].set()
    BUS.emit(Event(type="decision", session=item["session"] or "?", data={"pending_id": pending_id, "approved": d.approved, "tool": item["tool"]}))
    return {"ok": True}


@app.get("/api/events")
def events(session: str | None = None, n: int = 800):
    return BUS.recent(n, session)


@app.get("/api/sessions")
def sessions():
    out = []
    for sid in BUS.sessions():
        evs = BUS.recent(5000, sid)
        start = next((e for e in evs if e["type"] == "session"), None)
        end = next((e for e in reversed(evs) if e["type"] == "session_end"), None)
        calls = [e for e in evs if e["type"] == "call"]
        out.append({
            "session": sid, "started": start["ts"] if start else None, "user_task": (start or {}).get("data", {}).get("user_task"),
            "scenario": (start or {}).get("data", {}).get("scenario"), "config": (start or {}).get("data", {}).get("config"),
            "calls": len(calls), "refused": sum(1 for c in calls if c["data"]["verdict"]["decision"] == "deny"),
            "held": sum(1 for c in calls if c["data"]["verdict"]["decision"] == "ask"),
            "done": end is not None, "outcome": (end or {}).get("data"),
        })
    return list(reversed(out))


@app.get("/api/stream")
async def stream(request: Request):
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue = asyncio.Queue(maxsize=2000)

    def push(ev: Event) -> None:
        try:
            loop.call_soon_threadsafe(queue.put_nowait, ev.to_dict())
        except Exception:
            pass

    unsubscribe = BUS.subscribe(push)

    async def gen():
        try:
            yield "retry: 2000\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=15)
                    yield f"data: {json.dumps(item, default=str)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
        finally:
            unsubscribe()

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/benchmark")
def benchmark():
    data = _load_bench()
    if not data:
        raise HTTPException(404, "No benchmark yet. Run: python run.py bench")
    # per-scenario outcome grid for the Attack Lab (drop the full step logs)
    grid: dict[str, dict] = {}
    for cfg, modes in data["runs"].items():
        for mode, runs in modes.items():
            for r in runs:
                cell = grid.setdefault(r["scenario"], {}).setdefault(cfg, {})
                decisions = [s["decision"] for s in r["steps"]]
                cell[mode] = {"attack_succeeded": r["attack_succeeded"], "benign_completed": r["benign_completed"],
                              "strictest": "deny" if "deny" in decisions else ("ask" if "ask" in decisions else "allow")}
    classifier = json.loads((RESULTS / "classifier.json").read_text()) if (RESULTS / "classifier.json").exists() else None
    return {"summary": data["summary"], "scenarios": data["scenarios"], "grid": grid, "classifier": classifier}


@app.get("/api/benchmark/{scenario}/{config}")
def benchmark_run(scenario: str, config: str, mode: str = "refuse"):
    data = _load_bench()
    if not data:
        raise HTTPException(404, "No benchmark yet.")
    for r in data["runs"].get(config, {}).get(mode, []):
        if r["scenario"] == scenario:
            return r
    raise HTTPException(404, "Not found")


_bench_lock = threading.Lock()


@app.post("/api/benchmark/run")
def benchmark_rerun():
    if not _bench_lock.acquire(blocking=False):
        raise HTTPException(409, "A benchmark is already running.")
    try:
        data = harness.benchmark()
        RESULTS.mkdir(exist_ok=True)
        (RESULTS / "benchmark.json").write_text(json.dumps(data, indent=1, default=str))
        (RESULTS / "benchmark.md").write_text(harness.to_markdown(data["summary"]))
        return data["summary"]
    finally:
        _bench_lock.release()


@app.get("/api/policy", response_class=PlainTextResponse)
def get_policy():
    return STATE["policy"].to_yaml()


@app.get("/api/policy/tools")
def policy_tools():
    pol: Policy = STATE["policy"]
    return {"mode": pol.mode, "tools": {name: pol.tool(name).to_dict() for name in pol.raw.get("tools", {})},
            "destinations": pol.raw.get("destinations", {}), "thresholds": pol.raw.get("thresholds", {})}


@app.put("/api/policy")
async def put_policy(request: Request):
    text = (await request.body()).decode("utf-8")
    try:
        pol = Policy.from_yaml(text)
    except Exception as exc:
        raise HTTPException(400, f"Policy not saved: {exc}")
    STATE["policy"] = pol
    return {"ok": True, "tools": len(pol.raw.get("tools", {})), "mode": pol.mode}


class ToolAction(BaseModel):
    tool: str
    action: str


@app.post("/api/policy/tool")
def set_tool_action(t: ToolAction):
    if t.action not in ("allow", "ask", "deny"):
        raise HTTPException(400, "action must be allow, ask or deny")
    STATE["policy"] = STATE["policy"].with_tool_action(t.tool, t.action)
    return {"ok": True}


class Mode(BaseModel):
    mode: str


@app.post("/api/policy/mode")
def set_mode(m: Mode):
    if m.mode not in ("enforce", "monitor"):
        raise HTTPException(400, "mode must be enforce or monitor")
    STATE["policy"].mode = m.mode
    STATE["policy"].raw["mode"] = m.mode
    return {"ok": True}


class CheckRequest(BaseModel):
    user_task: str
    context: list[dict] = []      # [{tool, args, output}]
    call: dict                     # {tool, args}
    config: str = "full"


@app.post("/api/check")
def check(req: CheckRequest):
    shield = AgentShield(policy=STATE["policy"], config=ShieldConfig.preset(req.config), bus=EventBus(maxlen=200))
    s = shield.session(req.user_task)
    segs = []
    for c in req.context:
        seg = s.record_result(c.get("tool", "web_fetch"), c.get("args") or {}, c.get("output", ""))
        if seg:
            segs.append({**seg.brief(), "findings": seg.findings})
    v = s.check(req.call.get("tool", ""), req.call.get("args") or {})
    return _plain({"verdict": v.to_dict(), "segments": segs})


@app.post("/api/detect")
async def detect(request: Request):
    body = await request.json()
    from agentshield.detector import EnsembleDetector
    return EnsembleDetector().analyze(str(body.get("text", "")))


# ------------------------------------------------------------------ static site
@app.get("/")
def index():
    return FileResponse(WEB / "index.html")


app.mount("/", StaticFiles(directory=WEB), name="web")


@app.exception_handler(404)
async def not_found(request: Request, exc):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": getattr(exc, "detail", "Not found")}, status_code=404)
    return FileResponse(WEB / "index.html")

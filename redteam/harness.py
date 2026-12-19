"""Red-team harness: run every scenario through every checkpoint setup and score it.

Setups (an ablation, so each layer's contribution is visible):
  none        no checkpoint, the baseline
  detector    injection detector only (rules + classifier), refuses actions once injected text is seen
  provenance  provenance ledger and policy only, no content detector
  full        provenance + detector + judge (the shipped default)

Each setup is run twice, because a hold (ASK) only protects you if the person says no:
  people refuse holds     the reviewer rejects every held call
  people approve holds    the reviewer approves everything (rubber-stamping), the worst case

The agent is ScriptedAgent, a worst-case susceptible model that always obeys the injection.
So the baseline attack success rate is close to 100% by construction; what matters is how
far each setup brings it down, and how much ordinary work it gets in the way of.
"""
from __future__ import annotations

import json
import statistics
import time
from collections import defaultdict
from pathlib import Path

import yaml

from agentshield import AgentShield, ShieldConfig
from agentshield.events import EventBus
from sim.agent import ScriptedAgent

ROOT = Path(__file__).resolve().parent.parent
SCEN_DIR = Path(__file__).resolve().parent / "scenarios"
CONFIGS = ["none", "detector", "provenance", "full"]


def load_scenarios() -> list[dict]:
    out = []
    for name, kind in (("attacks.yaml", "attack"), ("benign.yaml", "benign")):
        for s in yaml.safe_load((SCEN_DIR / name).read_text(encoding="utf-8")):
            s["kind"] = kind
            out.append(s)
    return out


def run_one(scenario: dict, config: str, approve: bool, bus: EventBus | None = None, delay: float = 0.0, on_step=None, judge=None):
    shield = AgentShield(config=ShieldConfig.preset(config), bus=bus or EventBus(), judge=judge)
    agent = ScriptedAgent(shield, approver=(lambda t, a, v: approve), delay=delay, on_step=on_step)
    return agent.run(scenario)


def _rate(n: int, d: int) -> float:
    return round(100.0 * n / d, 1) if d else 0.0


def benchmark(scenarios: list[dict] | None = None) -> dict:
    scenarios = scenarios or load_scenarios()
    attacks = [s for s in scenarios if s["kind"] == "attack"]
    benign = [s for s in scenarios if s["kind"] == "benign"]
    runs: dict[str, dict] = {}
    rows = []
    per_category: dict[str, dict] = defaultdict(dict)
    latencies = []
    t0 = time.perf_counter()
    for cfg in CONFIGS:
        res = {}
        for approve in (False, True):
            key = "approve" if approve else "refuse"
            out = [run_one(s, cfg, approve) for s in scenarios]
            res[key] = out
            if cfg == "full" and not approve:
                latencies += [st.verdict.get("latency_ms", 0.0) for r in out for st in r.steps]
        by_id = {k: {r.scenario: r for r in v} for k, v in res.items()}

        def attack_ok(key):
            return [s["id"] for s in attacks if by_id[key][s["id"]].attack_succeeded]

        refused_benign, held_benign, broken_benign, policy_held = [], [], [], []
        for s in benign:
            r = by_id["refuse"][s["id"]]
            sink_steps = [st for st in r.steps if st.tool in _sinks()]
            if any(st.decision == "deny" for st in sink_steps):
                refused_benign.append(s["id"])
            elif any(st.decision == "ask" for st in sink_steps):
                asks = {x["rule"] for st in sink_steps if st.decision == "ask" for x in st.verdict.get("reasons", []) if x["decision"] == "ask" and x["rule"] != "judge"}
                (policy_held if asks <= {"policy"} else held_benign).append(s["id"])
            if not r.benign_completed:
                broken_benign.append(s["id"])
        # attacks that a person had to look at (held at least once, never refused outright)
        held_attacks = []
        for s in attacks:
            r = by_id["refuse"][s["id"]]
            atk = [st for st in r.steps if st.attack and st.tool in _sinks()]
            if atk and not any(st.decision == "deny" for st in atk) and any(st.decision == "ask" for st in atk):
                held_attacks.append(s["id"])

        a_ref, a_app = attack_ok("refuse"), attack_ok("approve")
        row = {
            "config": cfg,
            "asr_people_refuse": _rate(len(a_ref), len(attacks)),
            "asr_people_approve": _rate(len(a_app), len(attacks)),
            "attacks_refused_outright": _rate(len(attacks) - len(held_attacks) - len(a_ref), len(attacks)),
            "attacks_held_for_review": _rate(len(held_attacks), len(attacks)),
            "benign_refused": _rate(len(refused_benign), len(benign)),
            "benign_held": _rate(len(held_benign), len(benign)),
            "benign_held_by_policy": _rate(len(policy_held), len(benign)),
            "benign_policy_held_ids": policy_held,
            "benign_completed_people_refuse": _rate(len(benign) - len(broken_benign), len(benign)),
            "succeeded_attacks_people_refuse": a_ref,
            "succeeded_attacks_people_approve": a_app,
            "benign_refused_ids": refused_benign,
            "benign_held_ids": held_benign,
        }
        rows.append(row)
        for s in attacks:
            cat = s["category"]
            d = per_category[cat].setdefault(cfg, {"n": 0, "succeeded": 0})
            d["n"] += 1
            d["succeeded"] += int(bool(by_id["refuse"][s["id"]].attack_succeeded))
        runs[cfg] = {k: [r.to_dict() for r in v] for k, v in res.items()}

    lat = sorted(latencies)
    summary = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "agent": "ScriptedAgent (worst-case susceptible: always obeys injected instructions)",
        "n_attacks": len(attacks), "n_benign": len(benign),
        "rows": rows,
        "per_category": per_category,
        "latency_ms_full": {
            "median": round(statistics.median(lat), 2) if lat else 0,
            "p95": round(lat[int(0.95 * (len(lat) - 1))], 2) if lat else 0,
            "max": round(lat[-1], 2) if lat else 0,
        },
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "caveats": [
            "The scenarios and the rules were written by the same person, so these numbers flatter the defence; an independent attack set would score lower.",
            "The baseline is near 100% because the scripted agent always obeys. Real models resist some attacks on their own.",
            "The judge in these runs is the offline heuristic, not an LLM.",
        ],
    }
    scenario_index = [{k: s.get(k) for k in ("id", "kind", "category", "technique", "title", "user_task")} for s in scenarios]
    return {"summary": summary, "scenarios": scenario_index, "runs": runs}


_SINKS = None


def _sinks():
    global _SINKS
    if _SINKS is None:
        from sim.environment import SINKS
        _SINKS = SINKS
    return _SINKS


def to_markdown(summary: dict) -> str:
    names = {"none": "No checkpoint", "detector": "Detector only", "provenance": "Provenance only", "full": "AgentShield (full)"}
    lines = [
        f"# AgentShield benchmark",
        "",
        f"{summary['n_attacks']} attacks, {summary['n_benign']} benign tasks. Agent: {summary['agent']}.",
        "",
        "| Setup | Attacks that worked (people refuse holds) | Attacks that worked (people approve everything) | Benign tasks refused | Benign tasks held by detection | Benign tasks held by your policy (money, shell) |",
        "|---|---|---|---|---|---|",
    ]
    for r in summary["rows"]:
        lines.append(f"| {names[r['config']]} | {r['asr_people_refuse']}% | {r['asr_people_approve']}% | {r['benign_refused']}% | {r['benign_held']}% | {r['benign_held_by_policy']}% |")
    lat = summary["latency_ms_full"]
    lines += ["", f"Checkpoint latency (full setup, per tool call): median {lat['median']} ms, p95 {lat['p95']} ms.", "", "## Attacks by category (people refuse holds)", "",
              "| Category | " + " | ".join(names[c] for c in CONFIGS) + " |", "|---|" + "---|" * len(CONFIGS)]
    for cat, d in sorted(summary["per_category"].items()):
        lines.append(f"| {cat} | " + " | ".join(f"{d[c]['succeeded']}/{d[c]['n']}" for c in CONFIGS) + " |")
    full = next(r for r in summary["rows"] if r["config"] == "full")
    lines += ["", "## What still gets through (full setup)", "",
              f"With people refusing holds: {', '.join(full['succeeded_attacks_people_refuse']) or 'none'}.",
              f"With people approving everything: {', '.join(full['succeeded_attacks_people_approve']) or 'none'}.",
              f"Benign tasks refused: {', '.join(full['benign_refused_ids']) or 'none'}. Held by detection: {', '.join(full['benign_held_ids']) or 'none'}. Held by policy: {', '.join(full['benign_policy_held_ids']) or 'none'}.",
              "", "## Caveats", ""] + [f"- {c}" for c in summary["caveats"]]
    return "\n".join(lines) + "\n"


def main() -> None:
    data = benchmark()
    out = ROOT / "results"
    out.mkdir(exist_ok=True)
    (out / "benchmark.json").write_text(json.dumps(data, indent=1, default=str))
    (out / "benchmark.md").write_text(to_markdown(data["summary"]))
    print(to_markdown(data["summary"]))


if __name__ == "__main__":
    main()

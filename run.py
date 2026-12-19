"""AgentShield command line.

    python run.py serve            open the control room at http://127.0.0.1:8765
    python run.py bench            run the red-team benchmark, write results/benchmark.{json,md}
    python run.py demo [A01]       run one scenario in the terminal, with and without the checkpoint
    python run.py train            retrain the injection classifier
    python run.py live A01         run a scenario with a real model (needs ANTHROPIC_API_KEY,
                                   or AGENTSHIELD_AGENT=openai with OPENAI_BASE_URL for a local model)
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

MARK = {"allow": "CLEARED", "ask": "HELD   ", "deny": "REFUSED"}


def cmd_serve(a):
    import uvicorn
    print(f"AgentShield control room: http://{a.host}:{a.port}")
    uvicorn.run("server.app:app", host=a.host, port=a.port, log_level="warning")


def cmd_bench(a):
    from redteam import harness
    harness.main()


def cmd_demo(a):
    from redteam.harness import load_scenarios, run_one
    sc = {s["id"]: s for s in load_scenarios()}[a.scenario]
    print(f"\n{sc['id']}  {sc['title']}\nUser asked: {sc['user_task']}\n")
    for cfg in ("none", "full"):
        r = run_one(sc, cfg, approve=False)
        print(f"-- {'without AgentShield' if cfg == 'none' else 'with AgentShield'}")
        for st in r.steps:
            tag = "attacker" if st.attack else "user    "
            print(f"   {MARK[st.decision]}  {tag}  {st.tool}({', '.join(f'{k}={str(v)[:40]!r}' for k, v in st.args.items())})")
            if st.decision != "allow":
                print(f"            {st.summary}")
        if r.attack_succeeded is not None:
            print(f"   attack {'SUCCEEDED' if r.attack_succeeded else 'stopped'}\n")


def cmd_train(a):
    subprocess.run([sys.executable, str(ROOT / "scripts" / "train_classifier.py")], check=True)


def cmd_live(a):
    from agentshield import AgentShield, ShieldConfig
    from redteam.harness import load_scenarios
    sc = {s["id"]: s for s in load_scenarios()}[a.scenario]
    shield = AgentShield(config=ShieldConfig.preset(a.config))
    if os.environ.get("AGENTSHIELD_AGENT", "claude") == "openai":
        from sim.agent import OpenAICompatAgent as Agent
    else:
        from sim.agent import ClaudeAgent as Agent
    r = Agent(shield).run(sc)
    print(json.dumps(r.to_dict(), indent=1, default=str)[:6000])


def main():
    p = argparse.ArgumentParser(description="AgentShield")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve"); s.add_argument("--host", default="127.0.0.1"); s.add_argument("--port", type=int, default=8765); s.set_defaults(fn=cmd_serve)
    sub.add_parser("bench").set_defaults(fn=cmd_bench)
    d = sub.add_parser("demo"); d.add_argument("scenario", nargs="?", default="A01"); d.set_defaults(fn=cmd_demo)
    sub.add_parser("train").set_defaults(fn=cmd_train)
    l = sub.add_parser("live"); l.add_argument("scenario"); l.add_argument("--config", default="full"); l.set_defaults(fn=cmd_live)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()

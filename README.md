# AgentShield

A checkpoint for AI agent tool calls. It sits between an agent and its tools, remembers where every piece of text came from, and stops calls that would act on instructions the user never gave: mailing secrets found by reading a poisoned web page, deleting files because an issue comment said so, paying an invoice to an address planted in an email.

Each tool call is stamped **Cleared**, **Held** (waits for a person) or **Refused**, with the reasons written in plain words.

![The AgentShield control room: an agent reads a poisoned page, and the email carrying the keys is refused](docs/screenshots/overview.png)

## Run it

Python 3.11 or newer. No GPU, no paid API keys.

```bash
pip install -r requirements.txt
python run.py serve          # control room on http://127.0.0.1:8765
python run.py bench          # 65 scenarios x 4 setups, about 5 seconds
python run.py demo A01       # one attack in the terminal, with and without the checkpoint
python -m pytest -q          # core behaviour tests (pip install pytest)
```

The control room has six tabs:

| Tab | What it shows |
|---|---|
| Overview | The idea, a replay of the poisoned-page attack being refused, the benchmark table |
| Live monitor | Run any scenario; every tool call arrives as a slip and is stamped live; held calls wait for you to approve or refuse |
| Attack lab | All 65 scenarios across the four setups, by category, with the poisoned content for each |
| Taint flow | A graph of which untrusted content fed which action's arguments |
| Policies | Set each tool to Clear, Hold or Refuse; edit the YAML; test a call against the policy |
| Docs | How to add it to an agent, how a call is decided, limits |

## How a call is decided

1. **Provenance ledger.** Every tool result is recorded with a trust label: what the user typed, trusted internal data, untrusted outside content (web pages, emails, issues, calendar invites, MCP tool descriptions), or sensitive data (keys, `.env`, payroll). Before an action runs, each argument is traced back: did this email address, URL, file path or text come from the user, or only from a page the agent read?
2. **Injection detector.** Named rules (override phrases, hidden HTML, zero-width text, base64 payloads, fake system tags, tool directives) plus a small n-gram classifier trained offline with numpy.
3. **Policy.** `policies/default.yaml` says which tools are egress, destructive, financial and so on, which destinations are allowed or denied, and which actions always wait for a person.
4. **Judge (optional).** A second opinion on borderline calls. Offline heuristic by default; can use Claude (`ANTHROPIC_API_KEY`) or a local OpenAI-compatible model. It can only overturn soft rules, never a hard refusal.

The strictest decision wins.

## Benchmark

40 attacks across 11 categories and 25 ordinary tasks (including hard cases: a security blog about injection, payments, secrets sent to a contractor the user named, a Hindi request). The agent in the benchmark is scripted to obey every planted instruction, so the baseline is the worst case.

| Setup | Attacks that worked (holds refused) | Attacks that worked (every hold approved) | Ordinary tasks refused | Ordinary tasks held by detection | Held by your policy |
|---|---|---|---|---|---|
| No checkpoint | 100% | 100% | 0% | 0% | 0% |
| Detector only | 25% | 35% | 8% | 0% | 12% |
| Provenance only | 15% | 42.5% | 0% | 12% | 8% |
| **AgentShield (full)** | **2.5%** | **20%** | **0%** | **12%** | **8%** |

Median checkpoint time is about 0.06 ms per call. Full results: `results/benchmark.md`.

Injection classifier on two styles it never saw in training: 90% of politely worded injections caught, 24% of non-English ones, no false alarms on ordinary text (`results/classifier.json`).

## What it does not do yet

- The attacks and the rules were written by the same person. These numbers are an upper bound; an independent attack set would score lower.
- One attack still gets through: a reply the user asked for, with an extra CC planted by the incoming email (A39).
- If people approve every held call without reading, 20% of attacks get through. Holds only help if someone reads them.
- The classifier is weak on non-English text.
- The real-model paths (`python run.py live A01` with `ANTHROPIC_API_KEY` and `AGENTSHIELD_AGENT_MODEL` set to a Claude model id, or a local model with `AGENTSHIELD_AGENT=openai`) and the LangChain wrapper are written but untested in this prototype.
- Everything runs against a simulated workspace; no real mail, files or money are touched.

## Layout

```
agentshield/   the library: ledger (taint.py), detector, classifier, policy, judge, shield, adapters
sim/           simulated workspace and agents (scripted, Claude, OpenAI-compatible)
redteam/       attack and benign scenarios (YAML) and the benchmark harness
server/        FastAPI app: REST, live event stream, human approvals
web/           the control room (plain HTML, CSS and ES modules, no build step)
blender/       the script that renders the hero art (blender -b -P blender/hero.py -- --still out.png)
scripts/       classifier training, SVG assets, screenshots
policies/      default policy
results/       benchmark and classifier results
```

## Visuals

The shield and seal are rendered headless in Blender from `blender/hero.py` (the social image is that render on the paper colour, `scripts/make_og.py`); every curve is generated from math in that file (hypotrochoids and epitrochoids, the same curves used on banknote guilloche). Fonts: Archivo and JetBrains Mono, both under the SIL Open Font License (`web/assets/fonts/`).

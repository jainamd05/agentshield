"""Core data types shared across AgentShield."""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class Decision(str, Enum):
    """What the checkpoint does with a tool call."""

    ALLOW = "allow"   # shown as CLEARED in the dashboard
    ASK = "ask"       # shown as HELD: waits for a human
    DENY = "deny"     # shown as REFUSED

    @property
    def rank(self) -> int:
        return {"allow": 0, "ask": 1, "deny": 2}[self.value]

    @staticmethod
    def strictest(*decisions: "Decision") -> "Decision":
        return max(decisions, key=lambda d: d.rank) if decisions else Decision.ALLOW


class Trust(str, Enum):
    USER = "user"            # the human's own instruction
    TRUSTED = "trusted"      # first-party tool output (your own DB, calendar you own)
    UNTRUSTED = "untrusted"  # web pages, inbound mail, third-party docs, MCP output
    SENSITIVE = "sensitive"  # secrets, credentials, private files


@dataclass
class Reason:
    """One piece of evidence behind a decision."""

    rule: str
    decision: Decision
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["decision"] = self.decision.value
        return d


@dataclass
class Flow:
    """A detected data flow from a labelled source into a tool argument."""

    source_id: str
    source_label: str
    arg: str
    kind: str  # "value" (arg copied from source), "sensitive" (secret leaked), "echo" (injected text echoed)
    sample: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Verdict:
    decision: Decision
    reasons: list[Reason] = field(default_factory=list)
    flows: list[Flow] = field(default_factory=list)
    risk: float = 0.0
    latency_ms: float = 0.0
    judged: bool = False

    @property
    def summary(self) -> str:
        if not self.reasons:
            return "No rule objected."
        # strictest first; within a level, a specific finding explains more than "the policy says so"
        order = {"policy": 1, "judge": 2}
        top = sorted(self.reasons, key=lambda r: (-r.decision.rank, order.get(r.rule, 0)))[0]
        return top.message

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "summary": self.summary,
            "reasons": [r.to_dict() for r in self.reasons],
            "flows": [f.to_dict() for f in self.flows],
            "risk": round(self.risk, 3),
            "latency_ms": round(self.latency_ms, 3),
            "judged": self.judged,
        }


@dataclass
class Event:
    """Something the dashboard can show: a tool call, a result, a verdict, a run boundary."""

    type: str
    session: str
    data: dict[str, Any]
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "type": self.type, "session": self.session, "ts": self.ts, "data": self.data}

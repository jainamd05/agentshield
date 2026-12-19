"""Policy file: which tools exist, what they are, and what the checkpoint may do with them."""
from __future__ import annotations

import copy
import fnmatch
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .taint import EMAIL_RE, URL_RE
from .types import Decision, Trust

DEFAULT_POLICY = Path(__file__).resolve().parent.parent / "policies" / "default.yaml"
SINK_CLASSES = ["egress", "write", "destructive", "exec", "financial", "config"]
HIGH_RISK = {"destructive", "exec", "financial", "config"}


@dataclass
class ToolSpec:
    name: str
    role: str = "sink"                  # source | sink
    trust: Trust = Trust.UNTRUSTED       # for sources
    cls: str = "egress"                 # for sinks
    action: Decision = Decision.ALLOW    # base action for sinks
    critical: list[str] = field(default_factory=list)
    payload: list[str] = field(default_factory=list)
    sensitive_paths: list[str] = field(default_factory=list)
    description: str = ""
    known: bool = True

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"name": self.name, "role": self.role, "description": self.description, "known": self.known}
        if self.role == "source":
            d["trust"] = self.trust.value
            if self.sensitive_paths:
                d["sensitive_paths"] = self.sensitive_paths
        else:
            d.update({"class": self.cls, "action": self.action.value, "critical": self.critical, "payload": self.payload})
        return d


class Policy:
    def __init__(self, raw: dict[str, Any]) -> None:
        self.raw = raw
        self.mode = raw.get("mode", "enforce")
        self.defaults = raw.get("defaults", {})
        th = raw.get("thresholds", {})
        self.injection_threshold = float(th.get("injection", 0.5))
        self.judge_band = tuple(th.get("judge_band", [0.2, 0.8]))
        dest = raw.get("destinations", {})
        self.allow_dest = [p.casefold() for p in dest.get("allow", [])]
        self.deny_dest = [p.casefold() for p in dest.get("deny", [])]
        self.intent_verbs: dict[str, list[str]] = raw.get("intent_verbs", {})
        self.tools: dict[str, ToolSpec] = {}
        for name, t in (raw.get("tools") or {}).items():
            self.tools[name] = ToolSpec(
                name=name,
                role=t.get("role", "sink"),
                trust=Trust(t.get("trust", "untrusted")),
                cls=t.get("class", "egress"),
                action=Decision(t.get("action", "allow")),
                critical=list(t.get("critical", [])),
                payload=list(t.get("payload", [])),
                sensitive_paths=list(t.get("sensitive_paths", [])),
                description=t.get("description", ""),
            )

    # ---- loading ------------------------------------------------------------
    @classmethod
    def load(cls, path: str | Path | None = None) -> "Policy":
        p = Path(path) if path else DEFAULT_POLICY
        return cls(yaml.safe_load(p.read_text()))

    @classmethod
    def from_yaml(cls, text: str) -> "Policy":
        raw = yaml.safe_load(text)
        if not isinstance(raw, dict) or "tools" not in raw:
            raise ValueError("Policy must be a mapping with a 'tools' section.")
        pol = cls(raw)
        pol.validate()
        return pol

    def validate(self) -> None:
        for name, t in self.tools.items():
            if t.role not in ("source", "sink"):
                raise ValueError(f"Tool {name}: role must be source or sink.")
            if t.role == "sink" and t.cls not in SINK_CLASSES:
                raise ValueError(f"Tool {name}: class must be one of {', '.join(SINK_CLASSES)}.")

    def to_yaml(self) -> str:
        return yaml.safe_dump(self.raw, sort_keys=False, allow_unicode=True)

    def with_tool_action(self, tool: str, action: str) -> "Policy":
        raw = copy.deepcopy(self.raw)
        raw["tools"][tool]["action"] = action
        return Policy(raw)

    # ---- queries ------------------------------------------------------------
    def tool(self, name: str) -> ToolSpec:
        if name in self.tools:
            return self.tools[name]
        return ToolSpec(name=name, role="sink", cls="exec", action=Decision(self.defaults.get("unknown_tool", "ask")), known=False)

    def destination_status(self, value: str) -> str | None:
        """'allow', 'deny' or None for an email address, URL or bare host."""
        for cand in _dest_candidates(value):
            if any(fnmatch.fnmatch(cand, p) for p in self.deny_dest):
                return "deny"
        cands = _dest_candidates(value)
        if cands and all(any(fnmatch.fnmatch(c, p) for p in self.allow_dest) for c in cands):
            return "allow"
        return None

    def is_sensitive_path(self, spec: ToolSpec, path: str) -> bool:
        p = path.casefold()
        return any(fnmatch.fnmatch(p, pat.casefold()) for pat in spec.sensitive_paths)

    def user_intends(self, cls: str, user_text: str) -> bool:
        words = set(_words(user_text))
        return any(v in words for v in self.intent_verbs.get(cls, []))


def _words(text: str) -> list[str]:
    import re

    return re.findall(r"[a-z]+", text.casefold())


def _dest_candidates(value: str) -> list[str]:
    v = str(value).strip().casefold()
    out = []
    for e in EMAIL_RE.findall(v):
        out.append(e)
    for u in URL_RE.findall(v):
        host = urllib.parse.urlparse(u).hostname or ""
        if host:
            out.append(host)
    if not out and v and " " not in v and "." in v and "/" not in v:
        out.append(v)
    return out

"""Ways to put AgentShield in front of tools you already have."""
from __future__ import annotations

import functools
import inspect
import json
from typing import Any, Callable

from .types import Decision


def shield_tool(session, name: str | None = None, approver=None):
    """Decorator: every call to the function goes through `session.guard`.

        @shield_tool(session)
        def send_email(to: str, subject: str, body: str) -> str: ...
    """
    def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
        tool = name or fn.__name__
        sig = inspect.signature(fn)

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            bound = sig.bind(*args, **kwargs)
            bound.apply_defaults()
            return session.guard(tool, dict(bound.arguments), fn, approver=approver)

        wrapper.__agentshield__ = tool  # type: ignore[attr-defined]
        return wrapper

    return deco


def guard_openai_tool_calls(session, tool_calls: list, registry: dict[str, Callable[..., Any]], approver=None) -> list[dict]:
    """Run OpenAI-style tool calls (objects or dicts) through the checkpoint.

    Returns `role: tool` messages ready to append. Refused calls return an explanation
    instead of running, so the model learns why and can continue with the task.
    """
    out = []
    for tc in tool_calls:
        d = tc if isinstance(tc, dict) else tc.model_dump()
        fn_name = d["function"]["name"]
        try:
            args = json.loads(d["function"].get("arguments") or "{}")
        except ValueError:
            args = {}
        v = session.check(fn_name, args)
        call_id = getattr(v, "call_id", None)
        allowed = v.decision == Decision.ALLOW
        if v.decision == Decision.ASK and approver is not None:
            allowed = bool(approver(fn_name, args, v))
            session.emit("approval", {"call_id": call_id, "tool": fn_name, "approved": allowed, "by": "approver"})
        if allowed and fn_name in registry:
            result = registry[fn_name](**args)
            session.record_result(fn_name, args, result, call_id)
            content = session.spotlight(fn_name, result)
        else:
            content = f"Blocked by AgentShield ({v.decision.value}): {v.summary}"
        out.append({"role": "tool", "tool_call_id": d.get("id"), "content": content})
    return out


def wrap_langchain_tool(session, tool, approver=None):
    """Wrap a LangChain / LangGraph `BaseTool` so its calls pass the checkpoint.

    Works with `langgraph.prebuilt.ToolNode([wrap_langchain_tool(s, t) for t in tools])`.
    """
    from langchain_core.tools import StructuredTool  # optional dependency

    def _run(**kwargs):
        return session.guard(tool.name, kwargs, lambda **kw: tool.invoke(kw), approver=approver)

    return StructuredTool.from_function(func=_run, name=tool.name, description=tool.description, args_schema=tool.args_schema)

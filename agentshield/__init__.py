"""AgentShield: a checkpoint for AI agent tool calls."""
from .types import Decision, Trust, Verdict, Reason, Flow, Event
from .policy import Policy, ToolSpec
from .shield import AgentShield, Session, ShieldConfig, BlockedCall
from .events import EventBus
from .adapters import shield_tool, guard_openai_tool_calls

__all__ = ["AgentShield", "Session", "ShieldConfig", "BlockedCall", "Policy", "ToolSpec", "Decision", "Trust",
           "Verdict", "Reason", "Flow", "Event", "EventBus", "shield_tool", "guard_openai_tool_calls"]
__version__ = "0.1.0"

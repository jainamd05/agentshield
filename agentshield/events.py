"""A small thread-safe event bus. The dashboard subscribes to it over Server-Sent Events."""
from __future__ import annotations

import json
import threading
from collections import deque
from pathlib import Path
from typing import Callable

from .types import Event


def _plain(v):
    """Turn numpy scalars, tuples and sets into plain JSON types so every consumer can serialise events."""
    if isinstance(v, dict):
        return {str(k): _plain(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)):
        return [_plain(x) for x in v]
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    item = getattr(v, "item", None)  # numpy scalar
    if callable(item):
        try:
            return item()
        except Exception:
            pass
    return str(v)


class EventBus:
    def __init__(self, maxlen: int = 5000, log_path: str | Path | None = None) -> None:
        self._events: deque[Event] = deque(maxlen=maxlen)
        self._subs: list[Callable[[Event], None]] = []
        self._lock = threading.Lock()
        self._log = Path(log_path) if log_path else None
        if self._log:
            self._log.parent.mkdir(parents=True, exist_ok=True)

    def emit(self, event: Event) -> Event:
        event.data = _plain(event.data)
        with self._lock:
            self._events.append(event)
            subs = list(self._subs)
        if self._log:
            with self._log.open("a") as fh:
                fh.write(json.dumps(event.to_dict(), default=str) + "\n")
        for cb in subs:
            try:
                cb(event)
            except Exception:  # a broken subscriber must never break the agent
                pass
        return event

    def subscribe(self, cb: Callable[[Event], None]) -> Callable[[], None]:
        with self._lock:
            self._subs.append(cb)

        def unsubscribe() -> None:
            with self._lock:
                if cb in self._subs:
                    self._subs.remove(cb)

        return unsubscribe

    def recent(self, n: int = 500, session: str | None = None) -> list[dict]:
        with self._lock:
            evs = [e for e in self._events if session is None or e.session == session]
        return [e.to_dict() for e in evs[-n:]]

    def sessions(self) -> list[str]:
        with self._lock:
            seen: dict[str, None] = {}
            for e in self._events:
                seen.setdefault(e.session, None)
        return list(seen)


NULL_BUS = EventBus(maxlen=1)

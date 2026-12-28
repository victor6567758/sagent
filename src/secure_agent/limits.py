"""Small sliding-window limiter used by the AI gateway and the tool gateway.

An agent with its own identity can have its OWN rate limits and budget. If the
agent shared the user's account, the user and the agent would compete for the same quota.
"""
import time
from collections import defaultdict, deque
from collections.abc import Callable


class SlidingLimiter:
    """Allow at most `limit` units per `window` seconds, separately for each key."""

    def __init__(self, limit: int, window: float = 60.0, clock: Callable[[], float] = time.time) -> None:
        self.limit = limit
        self.window = window
        self.clock = clock
        self._events: defaultdict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, cost: int = 1) -> bool:
        """Record `cost` units and return True if the key is still under its limit, else False."""
        now = self.clock()
        events = self._events[key]
        while events and events[0] < now - self.window:   # forget old events
            events.popleft()
        if len(events) + cost > self.limit:
            return False
        events.extend([now] * cost)
        return True

"""Tiny in-memory sliding-window limiter (use Redis if you run more than one worker)."""
import time
from collections import defaultdict, deque

from config import RATE_LIMIT_PER_MINUTE

_hits = defaultdict(deque)


def allow(key: str, limit: int = RATE_LIMIT_PER_MINUTE, window: int = 60) -> bool:
    now = time.monotonic()
    q = _hits[key]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        return False
    q.append(now)
    return True


def reset():
    _hits.clear()

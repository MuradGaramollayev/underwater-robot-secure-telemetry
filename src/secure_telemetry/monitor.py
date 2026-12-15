"""Turns rejected frames into alerts."""

from collections import deque
from dataclasses import dataclass

#: Rejected frames per window that raise an alert. Bit errors can cause every
#: reason except a replay, which is reported only for frames with a valid tag.
REPLAY_LIMIT = 3
DEFAULT_LIMIT = 10


@dataclass(frozen=True)
class Alert:
    """One alert for the operator."""

    time: float
    kind: str
    count: int


class LinkMonitor:
    """Sliding-window counter for each reason."""

    def __init__(self, window_s: float = 60.0, silence_s: float = 30.0):
        self._window, self._silence = window_s, silence_s
        self._events: dict[str, deque[float]] = {}
        self._muted_until: dict[str, float] = {}
        self._last_valid: float | None = None

    def accepted(self, now: float) -> None:
        """Report a valid frame."""
        self._last_valid = now

    def rejected(self, reason: str, now: float) -> Alert | None:
        """Report a rejected frame. At most one alert per reason and window."""
        events = self._events.setdefault(reason, deque())
        events.append(now)
        while events[0] <= now - self._window:
            events.popleft()
        limit = REPLAY_LIMIT if reason == "replay" else DEFAULT_LIMIT
        if len(events) < limit or now < self._muted_until.get(reason, 0):
            return None
        self._muted_until[reason] = now + self._window
        return Alert(now, reason, len(events))

    def check_silence(self, now: float) -> Alert | None:
        """Alert when no valid frame arrives for a while (jamming or a lost robot)."""
        if self._last_valid is None or now - self._last_valid < self._silence:
            return None
        if now < self._muted_until.get("silence", 0):
            return None
        self._muted_until["silence"] = now + self._window
        return Alert(now, "silence", 0)

"""In-process pub/sub hub for pushing real-time SSE alerts and sync telemetry."""
from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


@dataclass(slots=True)
class LiveEvent:
    event: str
    data: dict[str, Any]

    def to_sse(self) -> str:
        payload = json.dumps(self.data, default=str)
        return f"event: {self.event}\ndata: {payload}\n\n"


class AlertEventHub:
    """Thread-safe pub/sub broker bridging sync workers and async SSE streams."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[LiveEvent]]] = []

    def publish(self, event: str, data: dict[str, Any]) -> None:
        msg = LiveEvent(
            event=event,
            data={**data, "timestamp": datetime.now(timezone.utc).isoformat()},
        )
        with self._lock:
            subs = list(self._subscribers)
        for loop, queue in subs:
            if not loop.is_closed():
                loop.call_soon_threadsafe(queue.put_nowait, msg)

    async def subscribe(self, *, heartbeat_seconds: float = 15.0, once: bool = False) -> AsyncIterator[str]:
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[LiveEvent] = asyncio.Queue()
        entry = (loop, queue)
        with self._lock:
            self._subscribers.append(entry)
        try:
            hello = LiveEvent(
                event="connected",
                data={"status": "live", "timestamp": datetime.now(timezone.utc).isoformat()},
            )
            yield hello.to_sse()
            if once:
                return
            while True:
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=heartbeat_seconds)
                    yield item.to_sse()
                except asyncio.TimeoutError:
                    hb = LiveEvent(
                        event="heartbeat",
                        data={"timestamp": datetime.now(timezone.utc).isoformat()},
                    )
                    yield hb.to_sse()
        finally:
            with self._lock:
                if entry in self._subscribers:
                    self._subscribers.remove(entry)


alert_hub = AlertEventHub()

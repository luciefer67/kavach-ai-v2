"""Thread-safe Real-Time WebSocket Broadcast Hub for Kavach AI v2."""

import asyncio
import threading
from typing import Any

from fastapi import WebSocket


class RealtimeHub:
    """Bridges synchronous inference/sniffer threads with async WebSocket SOC clients."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._clients: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = set()

    async def connect(self, websocket: WebSocket) -> tuple[asyncio.AbstractEventLoop, asyncio.Queue]:
        await websocket.accept()
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue = asyncio.Queue(maxsize=100)
        with self._lock:
            self._clients.add((loop, queue))
        return loop, queue

    def disconnect(self, client_entry: tuple[asyncio.AbstractEventLoop, asyncio.Queue]) -> None:
        with self._lock:
            self._clients.discard(client_entry)

    def active_connections(self) -> int:
        with self._lock:
            return len(self._clients)

    def broadcast(self, event_type: str, data: dict[str, Any]) -> None:
        """Non-blocking broadcast safe to call from any sync or async thread."""
        message = {"type": event_type, "data": data}
        with self._lock:
            targets = list(self._clients)

        for loop, queue in targets:
            try:
                loop.call_soon_threadsafe(self._safe_put, queue, message)
            except RuntimeError:
                pass

    @staticmethod
    def _safe_put(queue: asyncio.Queue, message: dict[str, Any]) -> None:
        if queue.full():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            queue.put_nowait(message)
        except asyncio.QueueFull:
            pass


hub = RealtimeHub()
